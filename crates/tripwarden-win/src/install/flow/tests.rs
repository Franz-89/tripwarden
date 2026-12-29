use std::cell::RefCell;
use std::collections::{BTreeMap, BTreeSet};
use std::rc::Rc;

use super::*;

mod desktop;

/// A PC in memory. The programs are told by their version.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Pc {
    installed: BTreeMap<&'static str, u32>,
    staged: BTreeMap<&'static str, u32>,
    old: BTreeMap<&'static str, u32>,
    service: State,
    /// Kept from starting while the programs are replaced.
    held: bool,
    data: Data,
    /// Those of ours that are there.
    parts: BTreeSet<Part>,
    /// Those whose place another has.
    taken: BTreeSet<Part>,
    /// Icons and windows that run.
    running: usize,
}

const PARTS: [Part; 3] = [Part::EventSource, Part::Shortcut, Part::Autostart];

impl Pc {
    fn new() -> Self {
        Self {
            installed: BTreeMap::new(),
            staged: BTreeMap::new(),
            old: BTreeMap::new(),
            service: State::Absent,
            held: false,
            data: Data::Missing,
            parts: BTreeSet::new(),
            taken: BTreeSet::new(),
            running: 0,
        }
    }

    fn with(version: u32, service: State) -> Self {
        let mut pc = Self::new();
        for program in PROGRAMS {
            pc.installed.insert(program.file_name(), version);
        }
        pc.service = service;
        pc.data = Data::Ours { quarantined: 0 };
        pc.parts = PARTS.into();
        pc
    }

    fn versions(&self) -> Vec<u32> {
        self.installed.values().copied().collect()
    }
}

#[derive(Debug)]
struct World {
    pc: Pc,
    calls: Vec<String>,
    /// The number of the step that fails.
    fail_at: Option<usize>,
    /// Once a program has been replaced, the service cannot be stopped.
    stuck_after_switch: bool,
}

#[derive(Clone)]
struct Fake(Rc<RefCell<World>>);

impl Fake {
    fn new(pc: Pc) -> Self {
        Self(Rc::new(RefCell::new(World {
            pc,
            calls: Vec::new(),
            fail_at: None,
            stuck_after_switch: false,
        })))
    }

    fn step(&self, call: impl Into<String>) -> Step {
        let mut world = self.0.borrow_mut();
        let call = call.into();
        world.calls.push(call.clone());
        if world.fail_at == Some(world.calls.len()) {
            return Err(format!("{call} failed"));
        }
        Ok(())
    }

    fn pc(&self) -> Pc {
        self.0.borrow().pc.clone()
    }

    fn calls(&self) -> Vec<String> {
        self.0.borrow().calls.clone()
    }

    fn change(&self, change: impl FnOnce(&mut Pc)) {
        change(&mut self.0.borrow_mut().pc);
    }

    fn install(&self, start: bool) -> Step<Vec<String>> {
        let (mut disk, mut services, mut desktop) = (self.clone(), self.clone(), self.clone());
        install(&mut disk, &mut services, &mut desktop, true, start)
    }

    fn uninstall(&self, data: bool, quarantine: bool) -> Step<Vec<String>> {
        let remove = Remove { data, quarantine };
        let (mut disk, mut services, mut desktop) = (self.clone(), self.clone(), self.clone());
        uninstall(&mut disk, &mut services, &mut desktop, true, remove)
    }
}

/// The version of the programs that are being installed.
const NEW: u32 = 2;

impl Disk for Fake {
    fn lock(&mut self) -> Step {
        self.step("lock")
    }

    fn open_sources(&mut self) -> Step {
        self.step("open_sources")
    }

    fn prepare(&mut self, folder: Folder) -> Step<Vec<String>> {
        self.step(format!("prepare {folder:?}"))?;
        if folder == Folder::Data && self.pc().data == Data::Missing {
            self.change(|pc| pc.data = Data::Ours { quarantined: 0 });
        }
        Ok(Vec::new())
    }

    fn stage(&mut self, program: Program) -> Step<Vec<String>> {
        self.step(format!("stage {program:?}"))?;
        self.change(|pc| {
            pc.staged.insert(program.file_name(), NEW);
        });
        Ok(Vec::new())
    }

    fn switch_in(&mut self) -> Step {
        self.step("switch_in")?;
        assert_ne!(self.pc().service, State::Active, "replaced while running");
        self.change(|pc| {
            pc.old = std::mem::replace(&mut pc.installed, std::mem::take(&mut pc.staged));
        });
        Ok(())
    }

    fn switch_back(&mut self) -> Step {
        self.step("switch_back")?;
        assert_ne!(self.pc().service, State::Active, "replaced while running");
        self.change(|pc| pc.installed = std::mem::take(&mut pc.old));
        Ok(())
    }

    fn finish(&mut self) -> Vec<String> {
        self.0.borrow_mut().calls.push("finish".into());
        self.change(|pc| {
            pc.staged.clear();
            pc.old.clear();
        });
        Vec::new()
    }

    fn grant_rules(&mut self) -> Step {
        self.step("grant_rules")
    }

    fn data(&mut self) -> Step<Data> {
        self.step("data")?;
        Ok(self.pc().data)
    }

    fn remove_programs(&mut self) -> Step<Vec<String>> {
        self.step("remove_programs")?;
        self.change(|pc| pc.installed.clear());
        Ok(Vec::new())
    }

    fn remove_data(&mut self) -> Step {
        self.step("remove_data")?;
        self.change(|pc| pc.data = Data::Missing);
        Ok(())
    }
}

impl Services for Fake {
    fn state(&mut self) -> Step<State> {
        self.step("state")?;
        Ok(self.pc().service)
    }

    fn hold(&mut self) -> Step {
        self.step("hold")?;
        self.change(|pc| pc.held = true);
        Ok(())
    }

    fn configure(&mut self) -> Step {
        // Fails after having made the service, as a later setting can.
        self.change(|pc| {
            if pc.service == State::Absent {
                pc.service = State::Stopped;
            }
        });
        self.step("configure")?;
        self.change(|pc| pc.held = false);
        Ok(())
    }

    fn delete(&mut self) -> Step {
        self.step("delete")?;
        self.change(|pc| {
            pc.service = State::Absent;
            pc.held = false;
        });
        Ok(())
    }

    fn start(&mut self) -> Step {
        let complete = self.pc().installed.len() == PROGRAMS.len();
        assert!(complete, "started without its programs");
        assert!(!self.pc().held, "started while held");
        // A start that fails or takes too long leaves the service starting.
        self.change(|pc| pc.service = State::Active);
        self.step("start")
    }

    fn stop(&mut self) -> Step {
        self.step("stop")?;
        let world = self.0.borrow();
        if world.stuck_after_switch && world.calls.iter().any(|call| call.starts_with("switch_in"))
        {
            return Err("it does not stop".into());
        }
        drop(world);
        self.change(|pc| pc.service = State::Stopped);
        Ok(())
    }
}

impl Desktop for Fake {
    fn close(&mut self) -> Closed {
        if let Err(left) = self.step("close") {
            return Closed {
                left: Some(left),
                ..Closed::default()
            };
        }
        let count = self.pc().running;
        self.change(|pc| pc.running = 0);
        Closed {
            count,
            ..Closed::default()
        }
    }

    fn add(&mut self, part: Part) -> Step<Outcome> {
        self.step(format!("add {part:?}"))?;
        let complete = self.pc().installed.len() == PROGRAMS.len();
        assert!(complete, "added without the programs");
        if self.pc().taken.contains(&part) {
            return Ok(Outcome::NotOurs("the place".into()));
        }
        let mut new = false;
        self.change(|pc| new = pc.parts.insert(part));
        Ok(if new {
            Outcome::Changed
        } else {
            Outcome::Unchanged
        })
    }

    fn remove(&mut self, part: Part) -> Step<Outcome> {
        self.step(format!("remove {part:?}"))?;
        if self.pc().taken.contains(&part) {
            return Ok(Outcome::NotOurs("the place".into()));
        }
        let mut there = false;
        self.change(|pc| there = pc.parts.remove(&part));
        Ok(if there {
            Outcome::Changed
        } else {
            Outcome::Unchanged
        })
    }
}

#[test]
fn without_elevation_nothing_is_even_looked_at() {
    let fake = Fake::new(Pc::new());
    let mut all = (fake.clone(), fake.clone(), fake.clone());
    let error = install(&mut all.0, &mut all.1, &mut all.2, false, true).unwrap_err();
    assert!(error.contains("administrator"), "{error}");
    let remove = Remove::default();
    uninstall(&mut all.0, &mut all.1, &mut all.2, false, remove).unwrap_err();
    start(&mut fake.clone(), false).unwrap_err();
    stop(&mut fake.clone(), false).unwrap_err();
    assert_eq!(fake.calls(), Vec::<String>::new());
}

#[test]
fn a_first_installation_does_not_start_unless_asked() {
    let fake = Fake::new(Pc::new());
    fake.install(false).unwrap();
    assert_eq!(fake.pc().service, State::Stopped);
    assert_eq!(fake.pc().versions(), [NEW; 3]);
    assert!(!fake.calls().contains(&"start".to_owned()));

    let fake = Fake::new(Pc::new());
    fake.install(true).unwrap();
    assert_eq!(fake.pc().service, State::Active);
}

#[test]
fn everything_is_checked_and_copied_before_the_service_is_stopped() {
    let fake = Fake::new(Pc::with(1, State::Active));
    fake.install(false).unwrap();
    assert_eq!(
        fake.calls(),
        [
            "lock",
            "state",
            "open_sources",
            "prepare Program",
            "prepare Data",
            "stage Service",
            "stage Analyzer",
            "stage Window",
            "close",
            "stop",
            "hold",
            "stop",
            "switch_in",
            "grant_rules",
            "configure",
            "start",
            "finish",
            "add EventSource",
            "add Shortcut",
            "add Autostart",
        ]
    );
    assert_eq!(fake.pc().service, State::Active);
    assert_eq!(fake.pc().versions(), [NEW; 3]);
}

#[test]
fn a_stopped_service_stays_stopped_and_the_user_is_told() {
    let fake = Fake::new(Pc::with(1, State::Stopped));
    let told = fake.install(false).unwrap();
    assert!(told.iter().any(|line| line.contains("`tripwarden start`")));
    assert_eq!(fake.pc().service, State::Stopped);
    assert_eq!(fake.pc().versions(), [NEW; 3]);
}

#[test]
fn a_failure_at_any_step_leaves_one_version_and_a_second_run_repairs() {
    for (before, start) in [
        (Pc::new(), false),
        (Pc::new(), true),
        (Pc::with(1, State::Stopped), false),
        (Pc::with(1, State::Stopped), true),
        (Pc::with(1, State::Active), false),
    ] {
        let clean = Fake::new(before.clone());
        clean.install(start).unwrap();
        let steps = clean.calls().len();
        for fail_at in 1..=steps {
            // It cannot fail.
            if clean.calls()[fail_at - 1] == "finish" {
                continue;
            }
            let fake = Fake::new(before.clone());
            fake.0.borrow_mut().fail_at = Some(fail_at);
            let result = fake.install(start);
            let call = fake.calls()[fail_at - 1].clone();
            let pc = fake.pc();
            let context = format!("{call}, from {before:?}, start {start}: {pc:?}");
            match call.as_str() {
                // Only the rules: told, and the rest goes on.
                "grant_rules" => {
                    let told = result.unwrap();
                    assert!(told.iter().any(|line| line.contains("rules")), "{context}");
                }
                "close" => {
                    let told = result.unwrap();
                    let warned = told.iter().any(|line| line.starts_with("warning: close "));
                    assert!(warned, "{told:?}, {context}");
                    assert_eq!(pc.versions(), [NEW; 3], "{context}");
                }
                // The first installation stays, to be looked into, and is whole.
                "start" if before.service == State::Absent => {
                    result.unwrap_err();
                    assert_eq!(pc.versions(), [NEW; 3], "{context}");
                    assert_eq!(pc.parts, PARTS.into(), "{context}");
                }
                // The PC is protected without them.
                part if part.starts_with("add ") => {
                    let told = result.unwrap();
                    let warned = told.iter().any(|line| line.starts_with("warning: add "));
                    assert!(warned, "{told:?}, {context}");
                    assert_eq!(pc.versions(), [NEW; 3], "{context}");
                }
                _ => {
                    result.unwrap_err();
                    assert_eq!(pc.versions(), before.versions(), "{context}");
                    assert_eq!(pc.service, before.service, "{context}");
                    assert_eq!(pc.parts, before.parts, "{context}");
                    assert!(!pc.held, "{context}");
                }
            }
            assert!(pc.staged.is_empty() && pc.old.is_empty(), "{context}");

            fake.0.borrow_mut().fail_at = None;
            fake.install(start).unwrap();
            assert_eq!(fake.pc().versions(), [NEW; 3], "{context}");
            assert_eq!(fake.pc().parts, PARTS.into(), "{context}");
        }
    }
}

#[test]
fn uninstalling_keeps_the_data() {
    let fake = Fake::new(Pc::with(1, State::Active));
    fake.uninstall(false, false).unwrap();
    let pc = fake.pc();
    assert_eq!(pc.service, State::Absent);
    assert!(pc.installed.is_empty() && pc.parts.is_empty());
    assert_eq!(pc.data, Data::Ours { quarantined: 0 });
    assert_eq!(
        fake.calls(),
        [
            "lock",
            "state",
            "remove Autostart",
            "close",
            "stop",
            "hold",
            "stop",
            "delete",
            "remove Shortcut",
            "remove EventSource",
            "remove_programs"
        ]
    );
}

#[test]
fn files_in_quarantine_are_not_deleted_without_being_asked_for_by_name() {
    let mut pc = Pc::with(1, State::Active);
    pc.data = Data::Ours { quarantined: 3 };
    let fake = Fake::new(pc.clone());
    let error = fake.uninstall(true, false).unwrap_err();
    assert!(error.contains("3 files"), "{error}");
    assert!(error.contains("--delete-quarantine-too"), "{error}");
    assert_eq!(fake.pc(), pc);

    fake.uninstall(true, true).unwrap();
    assert_eq!(fake.pc().data, Data::Missing);
}

#[test]
fn a_data_folder_of_another_is_not_deleted() {
    let mut pc = Pc::with(1, State::Stopped);
    pc.data = Data::Foreign;
    let fake = Fake::new(pc.clone());
    fake.uninstall(true, true).unwrap_err();
    assert_eq!(fake.pc(), pc);
}

#[test]
fn a_service_that_does_not_stop_is_left_with_its_programs() {
    let fake = Fake::new(Pc::with(1, State::Active));
    // lock, state, autostart, close, stop
    fake.0.borrow_mut().fail_at = Some(5);
    fake.uninstall(false, false).unwrap_err();
    assert_eq!(fake.pc(), Pc::with(1, State::Active));
}

#[test]
fn a_file_quarantined_while_stopping_keeps_the_data() {
    struct Late(Fake);
    impl Services for Late {
        fn state(&mut self) -> Step<State> {
            self.0.state()
        }
        fn hold(&mut self) -> Step {
            self.0.hold()
        }
        fn configure(&mut self) -> Step {
            self.0.configure()
        }
        fn delete(&mut self) -> Step {
            self.0.delete()
        }
        fn start(&mut self) -> Step {
            self.0.start()
        }
        fn stop(&mut self) -> Step {
            self.0.change(|pc| pc.data = Data::Ours { quarantined: 1 });
            self.0.stop()
        }
    }
    let fake = Fake::new(Pc::with(1, State::Active));
    let remove = Remove {
        data: true,
        quarantine: false,
    };
    let (mut disk, mut desktop) = (fake.clone(), fake.clone());
    let error = uninstall(
        &mut disk,
        &mut Late(fake.clone()),
        &mut desktop,
        true,
        remove,
    );
    let error = error.unwrap_err();
    assert!(error.contains("1 file"), "{error}");
    assert_eq!(fake.pc().data, Data::Ours { quarantined: 1 });
}

#[test]
fn start_and_stop_say_when_there_is_no_service() {
    let fake = Fake::new(Pc::new());
    let error = start(&mut fake.clone(), true).unwrap_err();
    assert!(error.contains("not installed"), "{error}");
    stop(&mut fake.clone(), true).unwrap_err();

    let fake = Fake::new(Pc::with(1, State::Stopped));
    start(&mut fake.clone(), true).unwrap();
    assert_eq!(fake.pc().service, State::Active);
    stop(&mut fake.clone(), true).unwrap();
    assert_eq!(fake.pc().service, State::Stopped);
    stop(&mut fake.clone(), true).unwrap();
}

#[test]
fn a_service_found_stopped_may_have_run_before_a_power_cut() {
    let fake = Fake::new(Pc::with(1, State::Stopped));
    struct Refusing(Fake);
    impl Services for Refusing {
        fn state(&mut self) -> Step<State> {
            self.0.state()
        }
        fn hold(&mut self) -> Step {
            self.0.hold()
        }
        fn configure(&mut self) -> Step {
            Err("refused".into())
        }
        fn delete(&mut self) -> Step {
            self.0.delete()
        }
        fn start(&mut self) -> Step {
            self.0.start()
        }
        fn stop(&mut self) -> Step {
            self.0.stop()
        }
    }
    let (mut disk, mut desktop) = (fake.clone(), fake.clone());
    let done = install(&mut disk, &mut Refusing(fake), &mut desktop, true, false);
    let error = done.unwrap_err();
    assert!(error.contains("`install --start` again, or"), "{error}");
}

#[test]
fn a_new_version_that_cannot_be_stopped_is_left_in_place() {
    let fake = Fake::new(Pc::with(1, State::Active));
    {
        let mut world = fake.0.borrow_mut();
        // lock, state, open, two folders, three copies, close, stop, hold, stop, switch,
        // rules, configure, start
        world.fail_at = Some(16);
        world.stuck_after_switch = true;
    }
    let error = fake.install(false).unwrap_err();
    assert!(error.contains("new version is left"), "{error}");
    // The next run finds the service stopped, and would leave it so.
    assert!(error.contains("`install --start` again"), "{error}");
    assert_eq!(fake.pc().versions(), [NEW; 3]);
    assert!(!fake.pc().held);
    assert!(
        !fake
            .calls()
            .iter()
            .any(|call| call.starts_with("switch_back"))
    );
}
