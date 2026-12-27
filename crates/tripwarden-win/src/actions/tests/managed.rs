//! Services, tasks, WMI subscriptions and Defender, with a stand-in for the interfaces that
//! would change them. What is read, registry keys and task files, is made by the tests.

use std::collections::HashMap;
use std::fs;
use std::sync::{Arc, Mutex};

use tripwarden_actions::{Failure, System};
use tripwarden_core::{Action, AutostartEntry, AutostartKind, ExclusionKind};
use windows_sys::Win32::System::Registry::REG_SZ;

use super::super::manager::Manager;
use super::super::wmi::Binding;
use super::super::{Places, WindowsSystem};
use super::{Sandbox, act, utf16, win_path};
use crate::autostart::wmi::Consumer;
use crate::defender::{DEFENDER_KEY, POLICY_KEY};

#[derive(Default)]
struct State {
    services: HashMap<String, u32>,
    tasks: HashMap<String, bool>,
    consumers: Vec<Consumer>,
    bindings: Vec<Binding>,
    /// The binding whose removal fails.
    stuck: Option<String>,
    /// Exclusions added or removed, and whether real-time protection was turned on.
    exclusions: Vec<(bool, ExclusionKind, String)>,
    enabled: bool,
}

type Shared = Arc<Mutex<State>>;
/// What the real `MSFT_MpPreference` does to the registry, done on the keys of the test.
type Registry = Box<dyn Fn(bool, ExclusionKind, &str) + Send>;

struct Fake {
    state: Shared,
    registry: Option<Registry>,
}

impl Manager for Fake {
    fn service_start(&mut self, name: &str) -> Result<Option<u32>, Failure> {
        Ok(self.state.lock().unwrap().services.get(name).copied())
    }
    fn set_service_start(&mut self, name: &str, start: u32) -> Result<(), Failure> {
        self.state
            .lock()
            .unwrap()
            .services
            .insert(name.to_owned(), start);
        Ok(())
    }
    fn task_enabled(&mut self, path: &str) -> Result<Option<bool>, Failure> {
        Ok(self.state.lock().unwrap().tasks.get(path).copied())
    }
    fn set_task_enabled(&mut self, path: &str, enabled: bool) -> Result<(), Failure> {
        self.state
            .lock()
            .unwrap()
            .tasks
            .insert(path.to_owned(), enabled);
        Ok(())
    }
    fn consumers(&mut self) -> Result<Vec<Consumer>, Failure> {
        Ok(self.state.lock().unwrap().consumers.clone())
    }
    fn bindings(&mut self) -> Result<Vec<Binding>, Failure> {
        Ok(self.state.lock().unwrap().bindings.clone())
    }
    fn unbind(&mut self, binding: &Binding) -> Result<(), Failure> {
        let mut state = self.state.lock().unwrap();
        if state.stuck.as_ref() == Some(&binding.path) {
            return Err(Failure::NotAllowed);
        }
        state.bindings.retain(|other| other != binding);
        Ok(())
    }
    fn bind(&mut self, binding: &Binding) -> Result<(), Failure> {
        self.state.lock().unwrap().bindings.push(binding.clone());
        Ok(())
    }
    fn add_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
        self.state
            .lock()
            .unwrap()
            .exclusions
            .push((true, kind, value.to_owned()));
        if let Some(registry) = &self.registry {
            registry(true, kind, value);
        }
        Ok(())
    }
    fn remove_exclusion(&mut self, kind: ExclusionKind, value: &str) -> Result<(), Failure> {
        self.state
            .lock()
            .unwrap()
            .exclusions
            .push((false, kind, value.to_owned()));
        if let Some(registry) = &self.registry {
            registry(false, kind, value);
        }
        Ok(())
    }
    fn enable_real_time(&mut self) -> Result<(), Failure> {
        self.state.lock().unwrap().enabled = true;
        Ok(())
    }
}

fn system(sandbox: &Sandbox, registry: Option<Registry>) -> (WindowsSystem, Shared) {
    let state = Shared::default();
    let mut system = sandbox.system();
    system.manager = Box::new(Fake {
        state: Arc::clone(&state),
        registry,
    });
    (system, state)
}

fn service(sandbox: &Sandbox) -> AutostartEntry {
    let program = sandbox.file("service.exe", b"not a real program");
    let below = r"HKLM\SYSTEM\CurrentControlSet\Services\Harmless";
    let command = format!("\"{}\"", program.display());
    sandbox.set_number(below, "Start", 2);
    sandbox.set_number(below, "Type", 0x10);
    sandbox.set_text(below, "ImagePath", &command);
    AutostartEntry {
        kind: AutostartKind::Service,
        location: r"HKLM\SYSTEM\CurrentControlSet\Services\Harmless".to_owned(),
        name: "Harmless".to_owned(),
        command,
        target: Some(win_path(&program)),
    }
}

#[test]
fn a_service_is_disabled_and_gets_its_start_type_back() {
    let sandbox = Sandbox::new();
    let (mut system, state) = system(&sandbox, None);
    let entry = service(&sandbox);
    let action = Action::RemoveAutostart(entry.clone());
    assert_eq!(system.prepare(&action), Err(Failure::AlreadyGone));
    let start = |state: &Shared| state.lock().unwrap().services["Harmless"];
    state
        .lock()
        .unwrap()
        .services
        .insert("Harmless".to_owned(), 2);

    let undo = act(&mut system, &action).expect("disable");
    assert_eq!(start(&state), 4);
    assert_eq!(system.prepare(&action), Err(Failure::AlreadyGone));
    for _ in 0..2 {
        system.undo(&undo).expect("enable");
        assert_eq!(start(&state), 2);
    }
    // Set to start on demand by someone else.
    state
        .lock()
        .unwrap()
        .services
        .insert("Harmless".to_owned(), 3);
    assert_eq!(system.undo(&undo), Err(Failure::Changed));
    assert_eq!(start(&state), 3);

    state
        .lock()
        .unwrap()
        .services
        .insert("Harmless".to_owned(), 2);
    system.prepare(&action).expect("prepare");
    let below = r"HKLM\SYSTEM\CurrentControlSet\Services\Harmless";
    sandbox.set_text(below, "ImagePath", "other.exe");
    assert_eq!(system.remove_autostart(&entry), Err(Failure::Changed));
    assert_eq!(start(&state), 2);
}

fn task(sandbox: &Sandbox, path: &str, action: &str) {
    let file = sandbox.folder.join("Tasks").join(&path[1..]);
    fs::create_dir_all(file.parent().unwrap()).unwrap();
    fs::write(file, format!("<Task><Actions>{action}</Actions></Task>")).unwrap();
}

#[test]
fn a_task_is_disabled_and_enabled_again() {
    let sandbox = Sandbox::new();
    let (mut system, state) = system(&sandbox, None);
    let exec = "<Exec><Command>harmless.exe</Command></Exec>";
    task(&sandbox, r"\Mine\task", exec);
    let entry = AutostartEntry {
        kind: AutostartKind::ScheduledTask,
        location: r"\Mine\task".to_owned(),
        name: r"\Mine\task".to_owned(),
        command: "harmless.exe".to_owned(),
        target: None,
    };
    let action = Action::RemoveAutostart(entry.clone());
    assert_eq!(system.prepare(&action), Err(Failure::AlreadyGone));
    state.lock().unwrap().tasks.insert(entry.name.clone(), true);
    let enabled = || state.lock().unwrap().tasks[r"\Mine\task"];

    let undo = act(&mut system, &action).expect("disable");
    assert!(!enabled());
    // Disabled already: nothing is recorded that would enable it.
    assert_eq!(system.prepare(&action), Err(Failure::AlreadyGone));
    for _ in 0..2 {
        system.undo(&undo).expect("enable");
        assert!(enabled());
    }
    task(
        &sandbox,
        r"\Mine\task",
        "<Exec><Command>other.exe</Command></Exec>",
    );
    assert_eq!(system.prepare(&action), Err(Failure::Changed));
    assert_eq!(system.undo(&undo), Err(Failure::Changed));

    // A component of Windows, named only by its class.
    let path = r"\Microsoft\Windows\Own\task";
    task(
        &sandbox,
        path,
        "<ComHandler><ClassId>{1}</ClassId></ComHandler>",
    );
    state.lock().unwrap().tasks.insert(path.to_owned(), true);
    let own = AutostartEntry {
        location: path.to_owned(),
        name: path.to_owned(),
        command: "COM {1}".to_owned(),
        ..entry.clone()
    };
    assert_eq!(
        system.prepare(&Action::RemoveAutostart(own)),
        Err(Failure::Refused)
    );
    let climbing = AutostartEntry {
        location: r"\..\Windows\x".to_owned(),
        ..entry
    };
    assert_eq!(
        system.prepare(&Action::RemoveAutostart(climbing)),
        Err(Failure::Refused)
    );
}

fn consumer(name: &str, class: &str) -> Consumer {
    Consumer {
        class: class.to_owned(),
        name: name.to_owned(),
        template: (class == "CommandLineEventConsumer").then(|| "harmless.exe".to_owned()),
        ..Consumer::default()
    }
}

fn binding(number: u32, consumer: &str) -> Binding {
    Binding {
        path: format!("__FilterToConsumerBinding.{number}"),
        filter: format!("__EventFilter.Name=\"f{number}\""),
        consumer: consumer.to_owned(),
        delivery_qos: Some(1),
        deliver_synchronously: Some(false),
        maintain_security_context: None,
        slow_down_providers: Some(true),
    }
}

#[test]
fn a_wmi_binding_is_removed_and_made_again() {
    let sandbox = Sandbox::new();
    let (mut system, state) = system(&sandbox, None);
    let own = r#"\\.\root\subscription:CommandLineEventConsumer.Name="mine""#;
    let others = binding(3, r#"CommandLineEventConsumer.Name="Mine else""#);
    {
        let mut state = state.lock().unwrap();
        state.consumers = vec![consumer("mine", "CommandLineEventConsumer")];
        state.bindings = vec![binding(1, own), binding(2, own), others.clone()];
    }
    let entry = AutostartEntry {
        kind: AutostartKind::WmiSubscription,
        location: r#"root\subscription:CommandLineEventConsumer.Name="mine""#.to_owned(),
        name: "mine".to_owned(),
        command: "harmless.exe".to_owned(),
        target: None,
    };
    let action = Action::RemoveAutostart(entry.clone());
    let all = state.lock().unwrap().bindings.clone();

    // One cannot be removed: the other is put back.
    state.lock().unwrap().stuck = Some(all[1].path.clone());
    assert_eq!(act(&mut system, &action), Err(Failure::NotAllowed));
    assert_eq!(state.lock().unwrap().bindings.len(), 3);
    state.lock().unwrap().stuck = None;

    let undo = act(&mut system, &action).expect("unbind");
    assert_eq!(
        state.lock().unwrap().bindings,
        std::slice::from_ref(&others)
    );
    assert_eq!(system.prepare(&action), Err(Failure::AlreadyGone));
    for _ in 0..2 {
        system.undo(&undo).expect("bind");
        let bound = state.lock().unwrap().bindings.clone();
        assert_eq!(bound.len(), 3);
        assert!(all.iter().all(|binding| bound.contains(binding)));
    }
    state.lock().unwrap().consumers[0].template = Some("other.exe".to_owned());
    assert_eq!(system.prepare(&action), Err(Failure::Changed));
    assert_eq!(system.undo(&undo), Err(Failure::Changed));
    state.lock().unwrap().consumers.clear();
    assert_eq!(system.undo(&undo), Err(Failure::AlreadyGone));

    // The log of the service manager, which every Windows has.
    let name = "SCM Event Log Consumer";
    state.lock().unwrap().consumers = vec![consumer(name, "NTEventLogEventConsumer")];
    let own = AutostartEntry {
        location: format!(r#"root\subscription:NTEventLogEventConsumer.Name="{name}""#),
        name: name.to_owned(),
        command: "NTEventLogEventConsumer".to_owned(),
        ..entry
    };
    assert_eq!(
        system.prepare(&Action::RemoveAutostart(own)),
        Err(Failure::Refused)
    );
}

#[test]
fn the_consumer_of_a_binding_is_compared_without_case() {
    let sandbox = Sandbox::new();
    let (mut system, state) = system(&sandbox, None);
    {
        let mut state = state.lock().unwrap();
        state.consumers = vec![consumer("mine", "CommandLineEventConsumer")];
        state.bindings = vec![binding(1, r#"CommandLineEventConsumer.Name="MINE""#)];
    }
    let entry = AutostartEntry {
        kind: AutostartKind::WmiSubscription,
        location: r#"root\subscription:CommandLineEventConsumer.Name="mine""#.to_owned(),
        name: "mine".to_owned(),
        command: "harmless.exe".to_owned(),
        target: None,
    };
    act(&mut system, &Action::RemoveAutostart(entry)).expect("unbind");
    assert!(state.lock().unwrap().bindings.is_empty());
}

/// A `MSFT_MpPreference` that writes the keys of the test.
fn preference(places: Places) -> Registry {
    Box::new(move |add, _, value| {
        let below = format!(r"{DEFENDER_KEY}\Exclusions\Paths");
        let key = super::super::registry::open(&places.machine, &below, 2, false)
            .unwrap()
            .unwrap();
        let name = crate::autostart::registry::wide(value);
        // SAFETY: a key of the test, open to write, and a NUL-terminated name.
        unsafe {
            use windows_sys::Win32::System::Registry::{RegDeleteValueW, RegSetValueExW};
            let status = match add {
                true => RegSetValueExW(key.0, name.as_ptr(), 0, REG_SZ, [0, 0].as_ptr(), 2),
                false => RegDeleteValueW(key.0, name.as_ptr()),
            };
            assert_eq!(status, 0);
        }
    })
}

#[test]
fn an_exclusion_is_removed_and_added_again() {
    let sandbox = Sandbox::new();
    let local = format!(r"HKLM\{DEFENDER_KEY}\Exclusions\Paths");
    let policy = format!(r"HKLM\{POLICY_KEY}\Exclusions\Paths");
    let value = r"C:\Some\Folder";
    sandbox.set_text(&local, value, "0");
    let (mut system, state) = system(&sandbox, Some(preference(sandbox.places())));
    let action = |value: &str| Action::RemoveExclusion {
        kind: ExclusionKind::Path,
        value: value.to_owned(),
    };
    // Asked with another case, removed and added with its own.
    let asked = action(r"c:\some\folder");
    let undo = act(&mut system, &asked).expect("remove");
    assert_eq!(sandbox.value(&local, value), None);
    assert_eq!(system.prepare(&asked), Err(Failure::AlreadyGone));
    for _ in 0..2 {
        system.undo(&undo).expect("add");
        assert!(sandbox.value(&local, value).is_some());
    }
    let kind = ExclusionKind::Path;
    assert_eq!(
        state.lock().unwrap().exclusions,
        [
            (false, kind, value.to_owned()),
            (true, kind, value.to_owned())
        ]
    );
    sandbox.set_text(&policy, value, "0");
    assert_eq!(system.prepare(&asked), Err(Failure::Managed));
    sandbox.set_text(&policy, r"C:\Managed", "0");
    assert_eq!(
        system.prepare(&action(r"C:\Managed")),
        Err(Failure::Managed)
    );
}

#[test]
fn a_change_that_defender_ignores_is_a_refusal() {
    let sandbox = Sandbox::new();
    let local = format!(r"HKLM\{DEFENDER_KEY}\Exclusions\Extensions");
    sandbox.set_text(&local, "tmp", "0");
    let (mut system, _) = system(&sandbox, None);
    let action = Action::RemoveExclusion {
        kind: ExclusionKind::Extension,
        value: "tmp".to_owned(),
    };
    assert_eq!(act(&mut system, &action), Err(Failure::Refused));
    assert_eq!(sandbox.value(&local, "tmp"), Some((REG_SZ, utf16("0"))));
}

#[test]
fn defender_is_turned_on_unless_a_policy_keeps_it_off() {
    let sandbox = Sandbox::new();
    let (mut system, state) = system(&sandbox, None);
    assert_eq!(system.prepare(&Action::EnableDefender), Ok(None));
    system.enable_defender().expect("enable");
    assert!(state.lock().unwrap().enabled);

    let real_time = format!(r"HKLM\{DEFENDER_KEY}\Real-Time Protection");
    sandbox.set_number(&real_time, "DisableRealtimeMonitoring", 1);
    assert_eq!(system.enable_defender(), Err(Failure::Refused));

    state.lock().unwrap().enabled = false;
    let policy = format!(r"HKLM\{POLICY_KEY}");
    sandbox.set_number(&policy, "DisableAntiSpyware", 1);
    assert_eq!(
        system.prepare(&Action::EnableDefender),
        Err(Failure::Managed)
    );
    assert_eq!(system.enable_defender(), Err(Failure::Managed));
    assert!(!state.lock().unwrap().enabled);
}

#[test]
fn undo_data_is_versioned_and_bounded() {
    let sandbox = Sandbox::new();
    let (mut system, _) = system(&sandbox, None);
    // `ERROR_UNKNOWN_REVISION`.
    let unknown = Err(Failure::Other(1305));
    for data in [
        &b""[..],
        b"{",
        br#"{"v":2,"kind":"service","name":"x","start":2}"#,
        &vec![b' '; (1 << 20) + 1],
    ] {
        assert_eq!(system.undo(data), unknown);
    }
}
