use std::fs;
use std::path::Path;

use tripwarden_actions::{Failure, System};
use tripwarden_core::{Action, AutostartEntry, AutostartKind, WinPath};
use windows_sys::Win32::System::Registry::{
    REG_BINARY, REG_DWORD, REG_EXPAND_SZ, REG_MULTI_SZ, REG_SZ,
};

use super::super::{Hive, Places};
use super::quarantine::elevated;
use super::{Sandbox, act, utf16, win_path};
use crate::autostart::com::{Com, create_shortcut};

pub(super) const RUN: &str = r"HKLM\Software\Microsoft\Windows\CurrentVersion\Run";
pub(super) const WINLOGON: &str = r"HKLM\Software\Microsoft\Windows NT\CurrentVersion\Winlogon";

pub(super) fn entry(
    kind: AutostartKind,
    location: &str,
    name: &str,
    command: &str,
    target: Option<&Path>,
) -> AutostartEntry {
    AutostartEntry {
        kind,
        location: location.to_owned(),
        name: name.to_owned(),
        command: command.to_owned(),
        target: target.map(win_path),
    }
}

/// A program of the test and the `Run` entry that starts it.
pub(super) fn run_entry(sandbox: &Sandbox, name: &str) -> (AutostartEntry, String) {
    let program = sandbox.file("app.exe", b"not a real program");
    let command = format!("\"{}\" -start", program.display());
    let entry = entry(AutostartKind::RunKey, RUN, name, &command, Some(&program));
    (entry, command)
}

#[test]
fn a_run_value_comes_back_byte_for_byte() {
    let sandbox = Sandbox::new();
    let mut system = sandbox.system();
    for (name, kind, tail) in [
        ("plain", REG_SZ, &[0u8, 0][..]),
        ("expandable", REG_EXPAND_SZ, &[0, 0]),
        ("not terminated", REG_SZ, &[]),
        ("more after the end", REG_SZ, &[0, 0, b'x', 0, 7]),
        // The default value of the key.
        ("", REG_SZ, &[0, 0]),
    ] {
        let (entry, command) = run_entry(&sandbox, name);
        let mut data = utf16(&command);
        data.truncate(data.len() - 2);
        data.extend_from_slice(tail);
        sandbox.set_value(RUN, name, kind, &data);
        let kept = sandbox.value(RUN, name).expect("set");

        let action = Action::RemoveAutostart(entry);
        let undo = act(&mut system, &action).unwrap_or_else(|e| panic!("{name}: {e:?}"));
        assert_eq!(sandbox.value(RUN, name), None, "{name}");
        for _ in 0..2 {
            system.undo(&undo).expect("put back");
            assert_eq!(sandbox.value(RUN, name), Some(kept.clone()), "{name}");
        }
    }
}

#[test]
fn a_value_that_is_not_what_was_seen_stays() {
    let sandbox = Sandbox::new();
    let mut system = sandbox.system();
    let (entry, command) = run_entry(&sandbox, "app");
    let action = Action::RemoveAutostart(entry.clone());
    assert_eq!(system.prepare(&action), Err(Failure::AlreadyGone));
    for (kind, data) in [
        (REG_BINARY, utf16(&command)),
        (REG_DWORD, vec![1, 0, 0, 0]),
        (REG_MULTI_SZ, utf16(&command)),
        (REG_SZ, utf16("other.exe")),
    ] {
        sandbox.set_value(RUN, "app", kind, &data);
        // The registry may add a terminator of its own.
        let kept = sandbox.value(RUN, "app");
        assert_eq!(system.prepare(&action), Err(Failure::Changed), "{kind}");
        assert_eq!(sandbox.value(RUN, "app"), kept);
    }

    // Changed between `prepare` and the removal, also without changing what it says.
    for changed in ["other.exe".to_owned(), format!("{command}\0more")] {
        sandbox.set_text(RUN, "app", &command);
        system.prepare(&action).expect("prepare");
        sandbox.set_value(RUN, "app", REG_SZ, &utf16(&changed));
        let kept = sandbox.value(RUN, "app");
        assert_eq!(system.remove_autostart(&entry), Err(Failure::Changed));
        assert_eq!(sandbox.value(RUN, "app"), kept);
    }
    sandbox.set_text(RUN, "app", &command);
    system.prepare(&action).expect("prepare");
    sandbox.delete_value(RUN, "app");
    assert_eq!(system.remove_autostart(&entry), Err(Failure::AlreadyGone));

    // Undoing does not write over what someone else has put there.
    sandbox.set_text(RUN, "app", &command);
    let undo = act(&mut system, &action).expect("remove");
    sandbox.set_text(RUN, "app", "other.exe");
    assert_eq!(system.undo(&undo), Err(Failure::Changed));
    assert_eq!(
        sandbox.value(RUN, "app"),
        Some((REG_SZ, utf16("other.exe")))
    );
}

#[test]
fn a_key_that_is_gone_is_made_again_and_only_run_keys_are_written() {
    let sandbox = Sandbox::new();
    let mut system = sandbox.system();
    let (mut entry, command) = run_entry(&sandbox, "app");
    let user = r"HKU\S-1-5-21-1-2-3-1001\Software\Microsoft\Windows\CurrentVersion\RunOnce";
    entry.location = user.to_owned();
    sandbox.set_text(user, "app", &command);
    let undo = act(&mut system, &Action::RemoveAutostart(entry.clone())).expect("remove");
    let once = wide_delete(&sandbox, user);
    assert!(once);
    system.undo(&undo).expect("put back");
    assert_eq!(sandbox.value(user, "app"), Some((REG_SZ, utf16(&command))));

    for location in [
        r"HKLM\Software\Somewhere",
        r"HKCR\Software\Microsoft\Windows\CurrentVersion\Run",
        r"HKU\Software\Microsoft\Windows\CurrentVersion\Run",
    ] {
        entry.location = location.to_owned();
        let action = Action::RemoveAutostart(entry.clone());
        assert_eq!(system.prepare(&action), Err(Failure::Refused), "{location}");
    }
}

/// Removes an empty key of the test.
pub(super) fn wide_delete(sandbox: &Sandbox, below: &str) -> bool {
    use windows_sys::Win32::System::Registry::{HKEY_CURRENT_USER, RegDeleteKeyW};
    let path = crate::autostart::registry::wide(&format!(r"{}\{below}", sandbox.key));
    // SAFETY: a NUL-terminated path of a key of this test.
    unsafe { RegDeleteKeyW(HKEY_CURRENT_USER, path.as_ptr()) == 0 }
}

#[test]
fn an_entry_of_windows_is_refused_and_an_interpreter_is_not() {
    let sandbox = Sandbox::new();
    let mut system = sandbox.system();
    let windows = super::super::windows_folder().expect("the Windows folder");
    let program = sandbox.folder.join("files").join("copy.exe");
    fs::copy(windows.join(r"System32\notepad.exe"), &program).expect("copy");
    let command = format!("\"{}\"", program.display());
    sandbox.set_text(RUN, "signed", &command);
    let signed = entry(
        AutostartKind::RunKey,
        RUN,
        "signed",
        &command,
        Some(&program),
    );
    assert_eq!(
        system.prepare(&Action::RemoveAutostart(signed)),
        Err(Failure::Refused)
    );

    // Signed by Microsoft too, but it runs what its command line says.
    let script = sandbox.folder.join("files").join("powershell.exe");
    fs::copy(windows.join(r"System32\notepad.exe"), &script).expect("copy");
    let command = format!("\"{}\" -w hidden -c 1", script.display());
    sandbox.set_text(RUN, "hidden", &command);
    let hidden = entry(
        AutostartKind::RunKey,
        RUN,
        "hidden",
        &command,
        Some(&script),
    );
    act(&mut system, &Action::RemoveAutostart(hidden)).expect("remove");
}

#[test]
fn a_winlogon_value_keeps_what_windows_puts_there() {
    let sandbox = Sandbox::new();
    let mut system = sandbox.system();
    let windows = sandbox.text("Windows");
    let program = sandbox.file("evil.exe", b"not a real program");
    let item = program.display().to_string();
    let userinit = format!(r"{windows}\system32\userinit.exe");
    let cases = [
        (
            "Shell",
            format!("explorer.exe, {item}"),
            "explorer.exe".to_owned(),
        ),
        ("Shell", item.clone(), "explorer.exe".to_owned()),
        (
            "Userinit",
            format!("{userinit},{item},"),
            format!("{userinit},"),
        ),
        ("Userinit", item.clone(), format!("{userinit},")),
    ];
    for (name, before, after) in cases {
        sandbox.set_text(WINLOGON, name, &before);
        let seen = entry(
            AutostartKind::Winlogon,
            WINLOGON,
            name,
            &item,
            Some(&program),
        );
        let undo = act(&mut system, &Action::RemoveAutostart(seen.clone())).expect("remove");
        assert_eq!(
            sandbox.value(WINLOGON, name),
            Some((REG_SZ, utf16(&after))),
            "{before}"
        );
        assert_eq!(
            system.prepare(&Action::RemoveAutostart(seen)),
            Err(Failure::AlreadyGone)
        );
        for _ in 0..2 {
            system.undo(&undo).expect("put back");
            assert_eq!(
                sandbox.value(WINLOGON, name),
                Some((REG_SZ, utf16(&before)))
            );
        }
        sandbox.set_text(WINLOGON, name, "someone else's");
        assert_eq!(system.undo(&undo), Err(Failure::Changed));
    }
    for (name, default) in [("Shell", "explorer.exe"), ("Userinit", userinit.as_str())] {
        sandbox.set_text(WINLOGON, name, default);
        let own = entry(AutostartKind::Winlogon, WINLOGON, name, default, None);
        assert_eq!(
            system.prepare(&Action::RemoveAutostart(own)),
            Err(Failure::Refused)
        );
    }
}

#[test]
fn a_registry_link_is_not_followed() {
    let sandbox = Sandbox::new();
    let mut system = sandbox.system();
    let (entry, command) = run_entry(&sandbox, "app");
    sandbox.set_text(r"elsewhere", "app", &command);
    let run = format!(r"{}\{RUN}", sandbox.key);
    let (parent, _) = run.rsplit_once('\\').expect("a parent");
    sandbox.set_text(
        parent
            .strip_prefix(&format!(r"{}\", sandbox.key))
            .expect("below"),
        "x",
        "x",
    );

    // The `Run` key of the test leads to another key of the test.
    create_link(&sandbox, RUN, "elsewhere");
    let done = system.prepare(&Action::RemoveAutostart(entry));
    // A link is only removed through the native call.
    delete_link(&run);
    assert_eq!(done, Err(Failure::Changed));
    assert_eq!(
        sandbox.value("elsewhere", "app"),
        Some((REG_SZ, utf16(&command)))
    );
}

/// Makes the key `at` of the test a link to the key `to` of the test, there or not.
pub(super) fn create_link(sandbox: &Sandbox, at: &str, to: &str) {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, KEY_SET_VALUE, REG_LINK, REG_OPTION_CREATE_LINK, RegCloseKey,
        RegCreateKeyExW, RegSetValueExW,
    };
    let target = utf16(&format!(
        r"\REGISTRY\USER\{}\{}\{to}",
        own_sid(),
        sandbox.key
    ));
    let target = &target[..target.len() - 2];
    let path = crate::autostart::registry::wide(&format!(r"{}\{at}", sandbox.key));
    let value = crate::autostart::registry::wide("SymbolicLinkValue");
    let mut link: HKEY = std::ptr::null_mut();
    // SAFETY: a link made below the key of this test, to another key below it.
    unsafe {
        assert_eq!(
            RegCreateKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                0,
                std::ptr::null(),
                REG_OPTION_CREATE_LINK,
                KEY_SET_VALUE | 0x20,
                std::ptr::null(),
                &mut link,
                std::ptr::null_mut(),
            ),
            0
        );
        assert_eq!(
            RegSetValueExW(
                link,
                value.as_ptr(),
                0,
                REG_LINK,
                target.as_ptr(),
                target.len() as u32
            ),
            0
        );
        RegCloseKey(link);
    }
}

pub(super) fn delete_link(path: &str) {
    use windows_sys::Win32::System::Registry::{
        HKEY, HKEY_CURRENT_USER, REG_OPTION_OPEN_LINK, RegCloseKey, RegOpenKeyExW,
    };
    #[link(name = "ntdll")]
    unsafe extern "system" {
        fn NtDeleteKey(key: HKEY) -> i32;
    }
    let path = crate::autostart::registry::wide(path);
    let mut key: HKEY = std::ptr::null_mut();
    // SAFETY: opens the link itself, a key of this test, and deletes it with `DELETE` access.
    unsafe {
        assert_eq!(
            RegOpenKeyExW(
                HKEY_CURRENT_USER,
                path.as_ptr(),
                REG_OPTION_OPEN_LINK,
                0x1_0000,
                &mut key
            ),
            0
        );
        assert_eq!(NtDeleteKey(key), 0);
        RegCloseKey(key);
    }
}

/// The identifier of the account running the tests, in text form.
fn own_sid() -> String {
    let done = std::process::Command::new("whoami")
        .args(["/user", "/fo", "csv", "/nh"])
        .output()
        .expect("run whoami");
    let text = String::from_utf8_lossy(&done.stdout);
    let start = text.find("S-1-").expect("an identifier");
    text[start..].trim_end().trim_end_matches('"').to_owned()
}

#[test]
fn a_startup_entry_goes_into_quarantine_and_comes_back() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    let startup = sandbox.folder.join("startup");
    let folder = startup.to_string_lossy().into_owned();
    let program = sandbox.file("app.exe", b"not a real program");
    let script = startup.join("run.bat");
    fs::write(&script, b"rem harmless").expect("write");
    let shortcut = startup.join("app.lnk");
    {
        let _com = Com::start();
        create_shortcut(&shortcut, &program, "-x").expect("shortcut");
    }
    let quoted = |path: &Path| format!("\"{}\"", path.display());
    let kind = AutostartKind::StartupFolder;
    let cases = [
        (
            entry(kind, &folder, "run.bat", &quoted(&script), Some(&script)),
            &script,
        ),
        (
            entry(
                kind,
                &folder,
                "app.lnk",
                &format!("{} -x", quoted(&program)),
                Some(&program),
            ),
            &shortcut,
        ),
    ];
    for (seen, path) in cases {
        let content = fs::read(path).expect("read");
        let undo = act(&mut system, &Action::RemoveAutostart(seen.clone()))
            .unwrap_or_else(|e| panic!("{}: {e:?}", seen.name));
        assert!(!path.exists());
        for _ in 0..2 {
            system.undo(&undo).expect("put back");
            assert_eq!(fs::read(path).expect("read"), content);
        }

        // Replaced between `prepare` and the removal.
        system
            .prepare(&Action::RemoveAutostart(seen.clone()))
            .expect("prepare");
        let mut changed = content.clone();
        changed.push(b' ');
        fs::write(path, &changed).expect("change");
        assert_eq!(system.remove_autostart(&seen), Err(Failure::Changed));
        assert_eq!(fs::read(path).expect("read"), changed);
    }
    let outside = entry(
        kind,
        &sandbox.text("files"),
        "app.exe",
        &quoted(&program),
        Some(&program),
    );
    assert_eq!(
        system.prepare(&Action::RemoveAutostart(outside)),
        Err(Failure::Refused)
    );
    let climbing = entry(kind, &folder, r"..\files\app.exe", &quoted(&program), None);
    assert_eq!(
        system.prepare(&Action::RemoveAutostart(climbing)),
        Err(Failure::Refused)
    );
}

#[test]
fn the_places_of_this_pc_are_those_of_windows() {
    let sandbox = Sandbox::new();
    let places = Places::of_this_pc(sandbox.folder.join("quarantine")).expect("places");
    assert_eq!(places.machine.hive, Hive::LocalMachine);
    assert_eq!(places.users.hive, Hive::Users);
    assert_eq!(
        (places.machine.prefix, places.users.prefix),
        (String::new(), String::new())
    );
    let windows = WinPath::new(places.windows.to_string_lossy());
    assert!(WinPath::new(places.tasks.to_string_lossy()).starts_with_folder(&windows.text));
    assert!(
        places
            .startup
            .iter()
            .any(|folder| folder.ends_with(r"\Programs\Startup"))
    );
    // Nothing was made.
    assert!(!places.quarantine.exists());
}
