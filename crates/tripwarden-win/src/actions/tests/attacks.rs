//! What someone without rights can do, who controls the folders, the keys and the moment.
//! Everything stays inside the folder and the key of each test.

use std::ffi::OsString;
use std::fs;
use std::os::windows::ffi::OsStringExt;
use std::os::windows::fs::OpenOptionsExt;
use std::os::windows::io::AsRawHandle;
use std::path::{Path, PathBuf};
use std::process::Command;
use std::sync::Arc;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::thread;
use std::time::{Duration, Instant};

use tripwarden_actions::{Failure, System};
use tripwarden_core::{Action, AutostartKind};
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{
    DACL_SECURITY_INFORMATION, OWNER_SECURITY_INFORMATION, SetFileSecurityW,
};
use windows_sys::Win32::Storage::FileSystem::{
    FILE_FLAG_BACKUP_SEMANTICS, FILE_FLAG_OPEN_REPARSE_POINT, FILE_WRITE_ATTRIBUTES,
};
use windows_sys::Win32::System::IO::DeviceIoControl;
use windows_sys::Win32::System::Registry::{
    HKEY_CURRENT_USER, REG_SZ, RegDeleteTreeW, RegSetKeyValueW,
};

use super::super::manager::limited;
use super::super::{Stage, file, own_startup, registry};
use super::autostart::{RUN, WINLOGON, create_link, delete_link, entry, run_entry, wide_delete};
use super::quarantine::{CONTENT, elevated, quarantine, set_permissions, sha256};
use super::{Sandbox, act, utf16, win_path};
use crate::autostart::registry::wide;

/// Makes the empty folder `folder` a junction to `target`, as anyone who may write its
/// attributes can, also while another holds it open. Fails on a folder that is not empty.
fn make_junction(folder: &Path, target: &Path) -> bool {
    let Ok(handle) = fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS | FILE_FLAG_OPEN_REPARSE_POINT)
        .open(folder)
    else {
        return false;
    };
    let name: Vec<u16> = format!(r"\??\{}", target.display())
        .encode_utf16()
        .collect();
    let bytes = (name.len() * 2) as u16;
    // Tag, length, reserved, offset and length of the two names, then both with their NUL.
    let mut data = 0xA000_0003u32.to_le_bytes().to_vec();
    for field in [bytes + 12, 0, 0, bytes, bytes + 2, 0] {
        data.extend(field.to_le_bytes());
    }
    data.extend(name.iter().flat_map(|unit| unit.to_le_bytes()));
    data.extend([0; 4]);
    let mut returned = 0;
    // SAFETY: `FSCTL_SET_REPARSE_POINT` with a buffer of the length passed.
    let done = unsafe {
        DeviceIoControl(
            handle.as_raw_handle(),
            0x0009_00A4,
            data.as_ptr().cast(),
            data.len() as u32,
            std::ptr::null_mut(),
            0,
            &mut returned,
            std::ptr::null_mut(),
        )
    };
    done != 0
}

fn entries(folder: &Path) -> usize {
    fs::read_dir(folder).expect("list").count()
}

/// Gives `path` the owner and permissions of `sddl`.
fn set_owner_and_permissions(path: &Path, sddl: &str) {
    let sddl = wide(sddl);
    let path = wide(&path.to_string_lossy());
    let mut descriptor = std::ptr::null_mut();
    // SAFETY: NUL-terminated strings; the descriptor is used once and freed.
    unsafe {
        assert_ne!(
            ConvertStringSecurityDescriptorToSecurityDescriptorW(
                sddl.as_ptr(),
                SDDL_REVISION_1,
                &mut descriptor,
                std::ptr::null_mut(),
            ),
            0
        );
        let parts = OWNER_SECURITY_INFORMATION | DACL_SECURITY_INFORMATION;
        let set = SetFileSecurityW(path.as_ptr(), parts, descriptor);
        windows_sys::Win32::Foundation::LocalFree(descriptor);
        assert_ne!(set, 0);
    }
}

/// A file of `size` zeros that takes no room on the disk.
fn huge(path: &Path, size: u64) {
    fs::write(path, b"").expect("create");
    let done = Command::new("fsutil")
        .args(["sparse", "setflag"])
        .arg(path)
        .output()
        .expect("run fsutil");
    assert!(done.status.success(), "{done:?}");
    let file = fs::OpenOptions::new().write(true).open(path).expect("open");
    file.set_len(size).expect("size");
}

/// A quarantined file in a folder of its own, and the victim that nothing may reach.
fn quarantined(sandbox: &Sandbox) -> (PathBuf, PathBuf, Vec<u8>) {
    let folder = sandbox.folder.join("files").join("home");
    fs::create_dir(&folder).expect("folder");
    let victim = sandbox.folder.join("files").join("victim");
    fs::create_dir(&victim).expect("folder");
    let path = folder.join("moved.bin");
    fs::write(&path, CONTENT).expect("write");
    fs::write(format!("{}:note", path.display()), b"a stream").expect("stream");
    let undo = act(&mut sandbox.system(), &quarantine(&path, CONTENT)).expect("quarantine");
    (path, victim, undo)
}

#[test]
fn a_temporary_moved_away_cannot_lead_a_restore_elsewhere() {
    for stage in [Stage::Restoring, Stage::Prepared] {
        let sandbox = Sandbox::new();
        if !elevated(&sandbox) {
            return;
        }
        let (path, victim, undo) = quarantined(&sandbox);
        let folder = path.parent().expect("parent").to_owned();
        let stolen = sandbox.folder.join("files").join("stolen");
        let mut system = sandbox.system();
        let (from, to, aside) = (folder.clone(), victim.clone(), stolen.clone());
        system.hook.run = Some((
            stage,
            Box::new(move || {
                for found in fs::read_dir(&from).expect("list") {
                    let _ = fs::rename(found.expect("entry").path(), &aside);
                }
                make_junction(&from, &to);
            }),
        ));
        let done = system.undo(&undo);
        assert_eq!(entries(&victim), 0, "{stage:?}: {done:?}");
        assert!(!stolen.exists(), "{stage:?}: the temporary was moved");
        assert_eq!(done, Ok(()), "{stage:?}");
        assert_eq!(fs::read(&path).expect("read"), CONTENT);
    }
}

#[test]
fn an_empty_folder_made_a_junction_during_a_restore_gets_nothing() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let (path, victim, undo) = quarantined(&sandbox);
    let folder = path.parent().expect("parent").to_owned();
    let mut system = sandbox.system();
    let (from, to) = (folder.clone(), victim.clone());
    system.hook.run = Some((
        Stage::Walked,
        Box::new(move || assert!(make_junction(&from, &to), "not made")),
    ));
    let done = system.undo(&undo);
    assert_eq!(entries(&victim), 0, "{done:?}");
    assert_eq!(done, Err(Failure::Changed));
    fs::remove_dir(&folder).expect("remove the junction");
    sandbox
        .system()
        .undo(&undo)
        .expect("the container was kept");
    assert_eq!(fs::read(&path).expect("read"), CONTENT);
}

#[test]
fn a_huge_file_fails_at_once() {
    const SIZE: u64 = 6 << 30;
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    let timed = |what: &str, since: Instant| {
        assert!(since.elapsed() < Duration::from_secs(5), "{what} was read");
    };

    let path = sandbox.file("huge.bin", b"");
    huge(&path, SIZE);
    let since = Instant::now();
    assert_eq!(
        act(&mut system, &quarantine(&path, CONTENT)),
        Err(Failure::Refused)
    );
    timed("the file to quarantine", since);

    let script = sandbox.folder.join("startup").join("huge.bat");
    huge(&script, SIZE);
    let folder = sandbox.text("startup");
    let command = format!("\"{}\"", script.display());
    let startup = AutostartKind::StartupFolder;
    let seen = entry(startup, &folder, "huge.bat", &command, Some(&script));
    let since = Instant::now();
    assert_eq!(
        system.prepare(&Action::RemoveAutostart(seen)),
        Err(Failure::Refused)
    );
    timed("the startup entry", since);

    // In the place of a quarantined file.
    let (place, _, undo) = quarantined(&sandbox);
    huge(&place, SIZE);
    let since = Instant::now();
    assert_eq!(system.undo(&undo), Err(Failure::Changed));
    timed("the file in the place", since);

    // The program of an entry, to know whose it is.
    let program = sandbox.file("huge.exe", b"");
    huge(&program, SIZE);
    let command = format!("\"{}\"", program.display());
    sandbox.set_text(RUN, "huge", &command);
    let seen = entry(AutostartKind::RunKey, RUN, "huge", &command, Some(&program));
    let since = Instant::now();
    act(&mut system, &Action::RemoveAutostart(seen)).expect("remove");
    timed("the program of the entry", since);
}

/// A value whose name is not valid text.
fn set_broken_name(sandbox: &Sandbox, below: &str, name: &[u16], text: &str) {
    let path = wide(&format!(r"{}\{below}", sandbox.key));
    let name: Vec<u16> = name.iter().copied().chain([0]).collect();
    let data = utf16(text);
    // SAFETY: NUL-terminated strings and the size of `data`; the key is of this test.
    let status = unsafe {
        RegSetKeyValueW(
            HKEY_CURRENT_USER,
            path.as_ptr(),
            name.as_ptr(),
            REG_SZ,
            data.as_ptr().cast(),
            data.len() as u32,
        )
    };
    assert_eq!(status, 0);
}

#[test]
fn a_name_that_cannot_be_read_is_refused_and_not_gone() {
    let sandbox = Sandbox::new();
    let mut system = sandbox.system();
    let (mut seen, command) = run_entry(&sandbox, "\u{FFFD}a");
    set_broken_name(&sandbox, RUN, &[0xD800, u16::from(b'a')], &command);
    let action = Action::RemoveAutostart(seen.clone());
    assert_eq!(system.prepare(&action), Err(Failure::Refused), "value");

    let name = OsString::from_wide(&[0xD800, 0x2e, 0x62, 0x61, 0x74]);
    let script = sandbox.folder.join("startup").join(&name);
    fs::write(&script, b"rem harmless").expect("write");
    let lossy = script.to_string_lossy().into_owned();
    seen = entry(
        AutostartKind::StartupFolder,
        &sandbox.text("startup"),
        &name.to_string_lossy(),
        &format!("\"{lossy}\""),
        Some(Path::new(&lossy)),
    );
    if let Some(target) = &mut seen.target {
        target.lossy = true;
    }
    let action = Action::RemoveAutostart(seen);
    assert_eq!(system.prepare(&action), Err(Failure::Refused), "file");

    // Rewriting the value would change the other item.
    let program = sandbox.file("evil.exe", b"not a real program");
    let item = program.display().to_string();
    let mut units: Vec<u16> = format!("explorer.exe, {item}, x").encode_utf16().collect();
    units.push(0xD800);
    let data: Vec<u8> = units.iter().flat_map(|unit| unit.to_le_bytes()).collect();
    sandbox.set_value(WINLOGON, "Shell", REG_SZ, &data);
    let kind = AutostartKind::Winlogon;
    let seen = entry(kind, WINLOGON, "Shell", &item, Some(&program));
    let action = Action::RemoveAutostart(seen);
    assert_eq!(system.prepare(&action), Err(Failure::Refused), "winlogon");
}

#[test]
fn an_account_that_has_signed_out_is_a_failure() {
    let sandbox = Sandbox::new();
    let mut system = sandbox.system();
    let sid = "S-1-5-21-1-2-3-1001";
    let run = format!(r"HKU\{sid}\Software\Microsoft\Windows\CurrentVersion\Run");
    let winlogon = format!(r"HKU\{sid}\Software\Microsoft\Windows NT\CurrentVersion\Winlogon");
    let (mut seen, command) = run_entry(&sandbox, "app");
    seen.location = run.clone();
    let action = Action::RemoveAutostart(seen.clone());
    // `ERROR_FILE_NOT_FOUND`, told as a failure.
    let failed = Err(Failure::Other(2));
    assert_eq!(system.prepare(&action), failed);
    let item = sandbox.text("files");
    let shell = entry(AutostartKind::Winlogon, &winlogon, "Shell", &item, None);
    assert_eq!(system.prepare(&Action::RemoveAutostart(shell)), failed);

    // Signed out between `prepare` and the removal.
    sandbox.set_text(&run, "app", &command);
    system.prepare(&action).expect("prepare");
    let hive = wide(&format!(r"{}\HKU\{sid}", sandbox.key));
    // SAFETY: removes a key of this test and what is below it.
    unsafe {
        assert_eq!(RegDeleteTreeW(HKEY_CURRENT_USER, hive.as_ptr()), 0);
    }
    assert_eq!(system.remove_autostart(&seen), Err(Failure::Other(2)));
}

#[test]
fn a_path_that_leads_elsewhere_is_changed() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let real = sandbox.folder.join("files").join("real");
    fs::create_dir(&real).expect("folder");
    let path = real.join("x.bin");
    fs::write(&path, CONTENT).expect("write");
    let link = sandbox.folder.join("files").join("link");
    sandbox.junction(&link, &real);
    let mut system = sandbox.system();
    let action = quarantine(&link.join("x.bin"), CONTENT);
    assert_eq!(act(&mut system, &action), Err(Failure::Changed));
    assert_eq!(fs::read(&path).expect("read"), CONTENT);
}

#[test]
fn only_a_startup_folder_inside_the_profile_is_accepted() {
    let user = |profile: &str, startup: &str| {
        let some = |text: &str| (!text.is_empty()).then(|| text.to_owned());
        (some(profile), some(startup))
    };
    let users = [
        user(r"C:\Users\a", r"C:\Users\A\AppData\Startup"),
        user(r"C:\Users\b", r"C:\Users\a\Documents"),
        user(r"C:\Users\c", r"C:\Users\cc\Startup"),
        user(r"C:\Users\d", r"C:\Users\d\..\a"),
        user("", r"C:\Users\e\Startup"),
        user(r"C:\Users\f", r"\\server\share"),
    ];
    let common = r"C:\ProgramData\Startup".to_owned();
    assert_eq!(
        own_startup(users.into_iter(), Some(common.clone())),
        [r"C:\Users\A\AppData\Startup".to_owned(), common]
    );
}

#[test]
fn a_call_that_never_answers_is_given_up() {
    static BUSY: AtomicBool = AtomicBool::new(false);
    let limit = Duration::from_millis(100);
    // `WAIT_TIMEOUT`.
    let late = Err(Failure::Other(258));
    let since = Instant::now();
    let slow = limited(&BUSY, limit, || {
        thread::sleep(Duration::from_secs(1));
        Ok(())
    });
    assert_eq!(slow, late);
    assert!(since.elapsed() < Duration::from_millis(900));
    let ran = Arc::new(AtomicBool::new(false));
    let mark = Arc::clone(&ran);
    let next = limited(&BUSY, limit, move || {
        mark.store(true, Ordering::SeqCst);
        Ok(())
    });
    assert_eq!(next, late);
    assert!(!ran.load(Ordering::SeqCst), "a second thread was started");
    thread::sleep(Duration::from_millis(1300));
    assert_eq!(limited(&BUSY, limit, || Ok(7)), Ok(7));
}

fn key_exists(sandbox: &Sandbox, below: &str) -> bool {
    use windows_sys::Win32::System::Registry::{KEY_READ, RegCloseKey, RegOpenKeyExW};
    let path = wide(&format!(r"{}\{below}", sandbox.key));
    let mut key = std::ptr::null_mut();
    // SAFETY: a NUL-terminated path; the handle is closed at once.
    unsafe {
        let found = RegOpenKeyExW(HKEY_CURRENT_USER, path.as_ptr(), 0, KEY_READ, &mut key) == 0;
        if found {
            RegCloseKey(key);
        }
        found
    }
}

#[test]
fn a_link_made_while_a_key_is_made_is_not_followed() {
    for dangling in [false, true] {
        let sandbox = Sandbox::new();
        let mut system = sandbox.system();
        let (seen, command) = run_entry(&sandbox, "app");
        sandbox.set_text(RUN, "app", &command);
        let undo = act(&mut system, &Action::RemoveAutostart(seen)).expect("remove");
        assert!(wide_delete(&sandbox, RUN));
        if !dangling {
            sandbox.set_text("elsewhere", "other", "x");
        }
        let inner = Sandbox {
            folder: sandbox.folder.join("files").join("none"),
            key: sandbox.key.clone(),
        };
        // Only the names are needed by the closure; nothing of it is removed.
        let inner = std::mem::ManuallyDrop::new(inner);
        let made = Arc::new(AtomicBool::new(false));
        let mark = Arc::clone(&made);
        registry::BEFORE_CREATE.set(Some(Box::new(move |part: &str| {
            if part == "Run" && !mark.swap(true, Ordering::SeqCst) {
                create_link(&inner, RUN, "elsewhere");
            }
        })));
        let done = system.undo(&undo);
        registry::BEFORE_CREATE.set(None);
        assert!(made.load(Ordering::SeqCst), "the link was not made");
        let value = sandbox.value("elsewhere", "app");
        let created = key_exists(&sandbox, "elsewhere");
        delete_link(&format!(r"{}\{RUN}", sandbox.key));
        assert_eq!(value, None, "written through the link: {done:?}");
        assert_eq!(
            created, !dangling,
            "the target of the link was made: {done:?}"
        );
        assert_eq!(done, Err(Failure::Changed), "dangling: {dangling}");
    }
}

#[test]
fn a_restore_from_the_view_keeps_the_container_beside_an_identical_file() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    let (path, _, undo) = quarantined(&sandbox);
    fs::write(&path, CONTENT).expect("the same content, without the stream");
    let item = system
        .quarantined()
        .expect("list")
        .into_iter()
        .find(|item| item.path == win_path(&path))
        .expect("listed");
    assert_eq!(item.sha256, sha256(CONTENT));
    assert_eq!(system.restore_quarantined(item.item), Err(Failure::Changed));
    fs::remove_file(&path).expect("free the place");
    system.undo(&undo).expect("the container was kept");
    let stream = format!("{}:note", path.display());
    assert_eq!(fs::read(stream).expect("stream"), b"a stream");
}

#[test]
fn a_restored_file_is_on_the_disk_before_its_container_goes() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let (_, _, undo) = quarantined(&sandbox);
    let mut system = sandbox.system();
    let at_rename = Arc::new(AtomicU32::new(u32::MAX));
    let seen = Arc::clone(&at_rename);
    system.hook.run = Some((
        Stage::Flushing,
        Box::new(move || seen.store(file::FLUSHES.get(), Ordering::SeqCst)),
    ));
    let before = file::FLUSHES.get();
    system.undo(&undo).expect("restore");
    assert!(at_rename.load(Ordering::SeqCst) >= before);
    assert!(
        file::FLUSHES.get() > at_rename.load(Ordering::SeqCst),
        "not flushed after the rename"
    );
}

#[test]
fn a_quarantine_folder_in_a_folder_of_others_is_refused() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    let data = sandbox.folder.join("data");
    let path = sandbox.file("kept.bin", CONTENT);
    let mut refused = |why: &str| {
        let done = act(&mut system, &quarantine(&path, CONTENT));
        assert_eq!(done.map(|_| ()), Err(Failure::Refused), "{why}");
        assert_eq!(system.quarantined(), Err(Failure::Refused), "{why}");
        assert!(path.exists());
    };
    let owned = "O:BAD:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)";
    // `FILE_DELETE_CHILD`: the users could rename the quarantine folder.
    set_owner_and_permissions(&data, &format!("{owned}(A;;0x40;;;BU)"));
    refused("users can rename in it");
    // Adding files and folders takes nothing away.
    set_owner_and_permissions(&data, &format!("{owned}(A;;0x6;;;BU)"));
    act(&mut system, &quarantine(&path, CONTENT)).expect("users can only add");

    // A folder made by a user.
    let sandbox = Sandbox::new();
    fs::create_dir_all(sandbox.quarantine().parent().expect("parent")).expect("create");
    let path = sandbox.file("kept.bin", CONTENT);
    let mut system = sandbox.system();
    let done = act(&mut system, &quarantine(&path, CONTENT));
    assert_eq!(done.map(|_| ()), Err(Failure::Refused), "a foreign folder");
    assert_eq!(entries(sandbox.quarantine().parent().expect("parent")), 0);
}

#[test]
fn a_permission_taken_from_everyone_does_not_keep_a_file() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    // Nobody may list the folder, or read the file.
    let deny = "D:P(D;;0x1;;;WD)(A;;FA;;;WD)";
    let allow = "D:P(A;;FA;;;WD)";
    for what in ["folder", "file"] {
        let folder = sandbox.folder.join("files").join(what);
        fs::create_dir(&folder).expect("folder");
        let path = folder.join("shut.bin");
        fs::write(&path, CONTENT).expect("write");
        let shut = if what == "folder" { &folder } else { &path };
        set_permissions(shut, deny);
        let mut system = sandbox.system();
        let done = act(&mut system, &quarantine(&path, CONTENT));
        let back = done.as_ref().ok().map(|undo| system.undo(undo));
        set_permissions(&folder, allow);
        if path.exists() {
            set_permissions(&path, allow);
        }
        assert_eq!(done.map(|_| ()), Ok(()), "{what}");
        assert_eq!(back, Some(Ok(())), "{what}");
        assert_eq!(fs::read(&path).expect("read"), CONTENT);
    }
}

#[test]
fn a_startup_folder_that_leads_elsewhere_is_not_read() {
    let sandbox = Sandbox::new();
    let startup = sandbox.folder.join("startup");
    let elsewhere = sandbox.folder.join("files").join("elsewhere");
    fs::create_dir(&elsewhere).expect("folder");
    fs::write(elsewhere.join("run.bat"), b"rem harmless").expect("write");
    fs::remove_dir(&startup).expect("remove");
    sandbox.junction(&startup, &elsewhere);
    let script = startup.join("run.bat");
    let command = format!("\"{}\"", script.display());
    let folder = sandbox.text("startup");
    let kind = AutostartKind::StartupFolder;
    let seen = entry(kind, &folder, "run.bat", &command, Some(&script));
    let done = sandbox.system().prepare(&Action::RemoveAutostart(seen));
    assert_eq!(done, Err(Failure::Changed));
}
