use std::fs;
use std::io::{self, Write as _};
use std::os::windows::fs::OpenOptionsExt;
use std::panic::{AssertUnwindSafe, catch_unwind};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use sha2::{Digest, Sha256 as Hasher};
use tripwarden_actions::{Failure, System};
use tripwarden_core::{Action, Sha256, WinPath};
use tripwarden_quarantine::read_metadata;
use windows_sys::Win32::Security::Authorization::{
    ConvertStringSecurityDescriptorToSecurityDescriptorW, SDDL_REVISION_1,
};
use windows_sys::Win32::Security::{DACL_SECURITY_INFORMATION, SetFileSecurityW};
use windows_sys::Win32::Storage::FileSystem::FILE_WRITE_ATTRIBUTES;

use super::super::{Stage, file};
use super::held::kept_at;
use super::{Fault, Sandbox, act, win_path};
use crate::autostart::registry::wide;

pub(super) const CONTENT: &[u8] = b"a harmless file of a test\r\n";
const ZONE: &[u8] = b"[ZoneTransfer]\r\nZoneId=3\r\n";

/// Whether this account can use a folder that only administrators can enter.
pub(super) fn elevated(sandbox: &Sandbox) -> bool {
    let path = sandbox.file("probe", b"probe");
    let done = act(&mut sandbox.system(), &quarantine(&path, b"probe")).map(|_| ());
    if done == Err(Failure::NotAllowed) {
        // Past the capture of the test harness: a test that did nothing must be seen.
        let _ = writeln!(io::stderr(), "not an administrator: not tested");
        return false;
    }
    true
}

pub(super) fn sha256(content: &[u8]) -> Sha256 {
    Sha256(Hasher::digest(content).into())
}

pub(super) fn quarantine(path: &Path, content: &[u8]) -> Action {
    Action::Quarantine {
        path: win_path(path),
        sha256: sha256(content),
    }
}

#[test]
fn a_file_behind_a_link_is_refused_before_anything_is_done() {
    let sandbox = Sandbox::new();
    sandbox.file("a.exe", CONTENT);
    let link = sandbox.folder.join("link");
    sandbox.junction(&link, &sandbox.folder.join("files"));
    let action = quarantine(&link.join("a.exe"), CONTENT);
    let prepared = sandbox.system().prepare(&action);
    assert_eq!(prepared.map(|_| ()), Err(Failure::Redirected));
}

#[test]
fn a_junction_put_into_the_real_path_is_told_as_redirected() {
    let sandbox = Sandbox::new();
    let real = sandbox.folder.join("files").join("real");
    fs::create_dir(&real).expect("folder");
    fs::write(real.join("a.exe"), CONTENT).expect("write");
    let action = quarantine(&real.join("a.exe"), CONTENT);
    sandbox.system().prepare(&action).expect("prepare");
    let moved = sandbox.folder.join("files").join("moved");
    fs::rename(&real, &moved).expect("rename");
    sandbox.junction(&real, &moved);
    let prepared = sandbox.system().prepare(&action);
    assert_eq!(prepared.map(|_| ()), Err(Failure::Redirected));
    fs::remove_dir(&real).expect("remove the junction");
}

/// The finding names the file where it really is: a link to it that is moved afterwards does
/// not lead the action elsewhere.
#[test]
fn quarantine_of_a_real_path_moves_that_file_and_leaves_the_junction() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let files = sandbox.folder.join("files");
    let (real, other) = (files.join("real"), files.join("other"));
    for folder in [&real, &other] {
        fs::create_dir(folder).expect("folder");
    }
    fs::write(real.join("a.exe"), CONTENT).expect("write");
    fs::write(other.join("a.exe"), b"of another").expect("write");
    let link = files.join("link");
    sandbox.junction(&link, &real);
    let action = quarantine(&real.join("a.exe"), CONTENT);
    fs::remove_dir(&link).expect("remove the junction");
    sandbox.junction(&link, &other);
    let mut system = sandbox.system();
    let undo = act(&mut system, &action).expect("quarantine");
    assert!(!real.join("a.exe").exists());
    assert_eq!(fs::read(link.join("a.exe")).expect("read"), b"of another");
    system.undo(&undo).expect("restore");
    assert_eq!(fs::read(real.join("a.exe")).expect("read"), CONTENT);
    assert_eq!(fs::read(link.join("a.exe")).expect("read"), b"of another");
    fs::remove_dir(&link).expect("remove the junction");
}

/// Everything about a file that a restore must give back.
#[derive(Debug, Clone, PartialEq)]
struct Snapshot {
    created: i64,
    modified: i64,
    accessed: i64,
    attributes: u32,
    security: Vec<u8>,
    content: Vec<u8>,
    streams: Vec<(String, Vec<u8>)>,
}

fn snapshot(path: &Path) -> Snapshot {
    let handle = fs::File::open(path).expect("open");
    let basic = file::basic(&handle).expect("times");
    let mut names = file::streams(&handle).expect("streams");
    names.sort();
    let streams = names
        .into_iter()
        .map(|name| {
            let stream = format!("{}:{name}", path.display());
            let content = fs::read(stream).expect("read a stream");
            (name, content)
        })
        .collect();
    let snapshot = Snapshot {
        created: basic.CreationTime,
        modified: basic.LastWriteTime,
        accessed: basic.LastAccessTime,
        attributes: basic.FileAttributes,
        security: file::security(&handle).expect("security"),
        content: fs::read(path).expect("read"),
        streams,
    };
    // Reading moved the time of the last access: it is put back.
    put_times(path, &snapshot);
    snapshot
}

fn put_times(path: &Path, snapshot: &Snapshot) {
    let handle = fs::OpenOptions::new()
        .access_mode(FILE_WRITE_ATTRIBUTES)
        .open(path)
        .expect("open");
    file::set_basic(
        &handle,
        snapshot.created as u64,
        snapshot.modified as u64,
        snapshot.accessed as u64,
        snapshot.attributes,
    )
    .expect("put the times back");
}

/// What a file that never left looks like: reading it for the checks moves the time of the
/// last access.
fn untouched(path: &Path, before: &Snapshot) {
    let now = snapshot(path);
    let accessed = now.accessed;
    assert_eq!(
        now,
        Snapshot {
            accessed,
            ..before.clone()
        }
    );
}

pub(super) fn set_permissions(path: &Path, sddl: &str) {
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
        let set = SetFileSecurityW(path.as_ptr(), DACL_SECURITY_INFORMATION, descriptor);
        windows_sys::Win32::Foundation::LocalFree(descriptor);
        assert_ne!(set, 0);
    }
}

/// A file with alternate streams, old times, hidden, system and read only, with permissions of
/// its own.
fn marked(sandbox: &Sandbox, name: &str) -> PathBuf {
    let path = sandbox.file(name, CONTENT);
    let stream = |name: &str| format!("{}:{name}", path.display());
    fs::write(stream("Zone.Identifier"), ZONE).expect("write a stream");
    fs::write(stream("empty"), b"").expect("write a stream");
    set_permissions(&path, "D:P(A;;FA;;;SY)(A;;FA;;;BA)(A;;FR;;;WD)");
    let handle = fs::OpenOptions::new()
        .write(true)
        .open(&path)
        .expect("open");
    let times = [125_000_000_000_000_000, 126_000_000_000_000_000u64];
    // Read only, hidden, system and archive.
    file::set_basic(&handle, times[0], times[1], times[1], 0x27).expect("set times");
    path
}

/// The files of the quarantine folder and the leftovers next to `path`.
fn leftovers(sandbox: &Sandbox, path: &Path) -> Vec<String> {
    let names = |folder: &Path| -> Vec<String> {
        fs::read_dir(folder).map_or_else(
            |_| Vec::new(),
            |entries| {
                entries
                    .map(|entry| {
                        entry
                            .expect("entry")
                            .file_name()
                            .to_string_lossy()
                            .into_owned()
                    })
                    .collect()
            },
        )
    };
    let mut left = names(&sandbox.quarantine());
    let near = names(path.parent().expect("parent"));
    left.extend(near.into_iter().filter(|name| name.ends_with(".tmp")));
    left
}

#[test]
fn a_restored_file_is_the_file_that_was_taken() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    // One with permissions of its own, one with those of its folder.
    let plain = sandbox.file("plain.bin", CONTENT);
    for path in [marked(&sandbox, "marked.bin"), plain] {
        let before = snapshot(&path);
        let mut system = sandbox.system();
        // Another program of this PC, as an indexer or Defender, may read the file at any
        // moment and move the time of the last access. Only that may differ, and in one of a
        // few rounds nothing does: a restore that did not give the time back would in none.
        let mut round = 1;
        let undo = loop {
            let undo = act(&mut system, &quarantine(&path, CONTENT)).expect("quarantine");
            assert!(!path.exists());
            let container = fs::File::open(kept_at(&sandbox, &undo, "twq")).expect("container");
            let kept = read_metadata(container).expect("metadata").metadata;
            assert_eq!(kept.path, win_path(&path));
            assert_eq!((kept.finding, kept.size), (7, CONTENT.len() as u64));
            assert_eq!(kept.sha256, sha256(CONTENT));

            system.undo(&undo).expect("restore");
            let after = snapshot(&path);
            if after == before {
                break undo;
            }
            let accessed = before.accessed;
            assert_eq!(Snapshot { accessed, ..after }, before);
            assert!(round < 5, "the time of the last access is not given back");
            round += 1;
            put_times(&path, &before);
        };
        system.undo(&undo).expect("restore again");
        untouched(&path, &before);
        assert!(
            !leftovers(&sandbox, &path)
                .iter()
                .any(|n| n.ends_with(".tmp"))
        );
    }
}

#[test]
fn a_file_that_is_not_the_one_approved_stays() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    let path = sandbox.file("replaced.bin", CONTENT);
    let action = quarantine(&path, CONTENT);
    fs::write(&path, b"another file").expect("replace");
    assert_eq!(act(&mut system, &action), Err(Failure::Changed));
    assert_eq!(fs::read(&path).expect("read"), b"another file");

    let missing = sandbox.folder.join("files").join("missing.bin");
    assert_eq!(
        act(&mut system, &quarantine(&missing, CONTENT)),
        Err(Failure::AlreadyGone)
    );
    // A folder stands where the file was.
    assert_eq!(
        act(
            &mut system,
            &quarantine(&sandbox.folder.join("files"), CONTENT)
        ),
        Err(Failure::Changed)
    );
    // Without `prepare` nothing could be taken back, so nothing is done.
    let path = sandbox.file("unprepared.bin", CONTENT);
    assert!(
        system
            .quarantine(&win_path(&path), &sha256(CONTENT))
            .is_err()
    );
    assert!(path.exists());
}

#[test]
fn paths_that_could_name_something_else_are_refused() {
    let sandbox = Sandbox::new();
    let mut system = sandbox.system();
    let path = sandbox
        .file("named.bin", CONTENT)
        .to_string_lossy()
        .into_owned();
    let lossy = WinPath {
        text: path.clone(),
        lossy: true,
    };
    for path in [
        lossy,
        WinPath::new(format!("{path}:stream")),
        WinPath::new(format!(r"\\?\{path}")),
        WinPath::new(format!("{path}. ")),
        WinPath::new(r"\\server\share\file"),
        WinPath::new("named.bin"),
    ] {
        let action = Action::Quarantine {
            path: path.clone(),
            sha256: sha256(CONTENT),
        };
        assert_eq!(system.prepare(&action), Err(Failure::Refused), "{path:?}");
    }
}

#[test]
fn a_file_that_another_writes_stays() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let path = sandbox.file("written.bin", CONTENT);
    let writer = fs::OpenOptions::new()
        .write(true)
        .share_mode(7)
        .open(&path)
        .expect("open to write");
    let mut system = sandbox.system();
    // `ERROR_SHARING_VIOLATION`.
    assert_eq!(
        act(&mut system, &quarantine(&path, CONTENT)),
        Err(Failure::Other(32))
    );
    drop(writer);
    assert!(path.exists());
}

#[test]
fn a_running_program_stays() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let program = sandbox.folder.join("files").join("running.exe");
    fs::copy(std::env::current_exe().expect("this program"), &program).expect("copy");
    let content = fs::read(&program).expect("read");
    let mut child = Command::new(&program)
        .args(["--exact", "actions::tests::process::helper"])
        .env("TRIPWARDEN_TEST_HELPER", "sleep")
        .stdout(Stdio::null())
        .spawn()
        .expect("start the copy");
    let mut system = sandbox.system();
    let kept = leftovers(&sandbox, &program);
    let done = act(&mut system, &quarantine(&program, &content));
    let _ = child.kill();
    let _ = child.wait();
    assert_eq!(done, Err(Failure::Refused));
    assert_eq!(fs::read(&program).expect("read"), content);
    assert_eq!(leftovers(&sandbox, &program), kept);
}

#[test]
fn a_program_signed_by_microsoft_stays() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let windows = super::super::windows_folder().expect("the Windows folder");
    let program = sandbox.folder.join("files").join("copy.exe");
    fs::copy(windows.join(r"System32\notepad.exe"), &program).expect("copy");
    let content = fs::read(&program).expect("read");
    let mut system = sandbox.system();
    assert_eq!(
        act(&mut system, &quarantine(&program, &content)),
        Err(Failure::Refused)
    );
    assert!(program.exists());
}

#[test]
fn a_file_with_another_name_stays() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let path = sandbox.file("linked.bin", CONTENT);
    let other = sandbox.folder.join("files").join("other name.bin");
    fs::hard_link(&path, &other).expect("hard link");
    let mut system = sandbox.system();
    assert_eq!(
        act(&mut system, &quarantine(&path, CONTENT)),
        Err(Failure::Refused)
    );
    assert!(path.exists() && other.exists());
}

#[test]
fn links_are_not_followed_to_where_nothing_is_touched() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    // A link at the end of the path.
    let target = sandbox.file("target.bin", CONTENT);
    let link = sandbox.folder.join("files").join("link.bin");
    if std::os::windows::fs::symlink_file(&target, &link).is_ok() {
        assert_eq!(
            act(&mut system, &quarantine(&link, CONTENT)),
            Err(Failure::Redirected)
        );
        assert!(target.exists() && fs::symlink_metadata(&link).is_ok());
    } else {
        println!("no right to create links: not tested");
    }
    // A junction in a parent folder that leads into the Windows folder of the test.
    let inside = sandbox.folder.join("Windows").join("system.bin");
    fs::write(&inside, CONTENT).expect("write");
    let junction = sandbox.folder.join("files").join("to windows");
    sandbox.junction(&junction, &sandbox.folder.join("Windows"));
    // Refused by its own path as part of Windows, and through the junction as behind a link.
    for (path, told) in [
        (inside.clone(), Failure::Refused),
        (junction.join("system.bin"), Failure::Redirected),
    ] {
        assert_eq!(
            act(&mut system, &quarantine(&path, CONTENT)),
            Err(told),
            "{path:?}"
        );
    }
    assert!(inside.exists());
}

#[test]
fn a_restore_never_follows_a_link_put_afterwards() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    let folder = sandbox.folder.join("files").join("deep").join("deeper");
    fs::create_dir_all(&folder).expect("folders");
    let path = folder.join("moved.bin");
    fs::write(&path, CONTENT).expect("write");
    let undo = act(&mut system, &quarantine(&path, CONTENT)).expect("quarantine");

    // The folder is now a junction into the Windows folder of the test.
    fs::remove_dir(&folder).expect("remove");
    let windows = sandbox.folder.join("Windows");
    sandbox.junction(&folder, &windows);
    assert_eq!(system.undo(&undo), Err(Failure::Changed));
    assert_eq!(fs::read_dir(&windows).expect("list").count(), 0);

    // The folders are gone: they are made again.
    fs::remove_dir(&folder).expect("remove the junction");
    fs::remove_dir(folder.parent().expect("parent")).expect("remove");
    system.undo(&undo).expect("restore");
    assert_eq!(fs::read(&path).expect("read"), CONTENT);
}

#[test]
fn a_restore_does_not_replace_what_was_put_there() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    let path = sandbox.file("taken.bin", CONTENT);
    let undo = act(&mut system, &quarantine(&path, CONTENT)).expect("quarantine");
    fs::write(&path, b"someone else's").expect("take the place");
    assert_eq!(system.undo(&undo), Err(Failure::Changed));
    assert_eq!(fs::read(&path).expect("read"), b"someone else's");
    fs::remove_file(&path).expect("free the place");
    system.undo(&undo).expect("the container was kept");
    assert_eq!(fs::read(&path).expect("read"), CONTENT);
}

#[test]
fn a_damaged_container_restores_nothing() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let mut system = sandbox.system();
    let path = sandbox.file("damaged.bin", CONTENT);
    let undo = act(&mut system, &quarantine(&path, CONTENT)).expect("quarantine");
    let container = kept_at(&sandbox, &undo, "twq");
    let good = fs::read(&container).expect("read");
    // In the header, in the metadata, in the content and in the last check.
    for at in [1, 60, good.len() - 40, good.len() - 1] {
        let mut bytes = good.clone();
        bytes[at] ^= 1;
        fs::write(&container, bytes).expect("damage");
        // `ERROR_FILE_CORRUPT`.
        assert_eq!(system.undo(&undo), Err(Failure::Other(1392)), "byte {at}");
        assert!(!path.exists());
        assert!(
            !leftovers(&sandbox, &path)
                .iter()
                .any(|n| n.ends_with(".tmp"))
        );
    }
    fs::write(&container, good).expect("repair");
    system.undo(&undo).expect("restore");
}

/// Runs `action` with a fault at `stage`; `None` when the program stopped there.
fn interrupted<T>(act: impl FnOnce() -> T) -> Option<T> {
    catch_unwind(AssertUnwindSafe(act)).ok()
}

#[test]
fn an_interrupted_quarantine_is_undone() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let stages = [
        Stage::Writing,
        Stage::Verified,
        Stage::Sealed,
        Stage::Deleted,
    ];
    for (number, stage) in stages.into_iter().enumerate() {
        for fault in [Fault::Crash, Fault::Fail(Failure::Other(5))] {
            let path = marked(
                &sandbox,
                &format!("stop {number} {}.bin", matches!(fault, Fault::Crash)),
            );
            let before = snapshot(&path);
            let kept = leftovers(&sandbox, &path);
            let mut system = sandbox.system();
            let action = quarantine(&path, CONTENT);
            let undo = system.prepare(&action).expect("prepare").expect("data");
            system.hook.at = Some((stage, fault));
            let done = interrupted(|| system.quarantine(&win_path(&path), &sha256(CONTENT)));
            match fault {
                Fault::Crash => assert!(done.is_none(), "{stage:?} not reached"),
                // After the original is gone nothing fails any more.
                _ if stage == Stage::Deleted => {}
                _ => {
                    assert_eq!(done, Some(Err(Failure::Other(5))), "{stage:?}");
                    // A failed action leaves things as they were.
                    untouched(&path, &before);
                    assert_eq!(leftovers(&sandbox, &path), kept, "{stage:?}");
                }
            }
            // As after a restart.
            let mut system = sandbox.system();
            for turn in 0..2 {
                system
                    .undo(&undo)
                    .unwrap_or_else(|e| panic!("{stage:?}: {e:?}"));
                // Only a deleted original is written back, with all its times; undoing again
                // reads it.
                match stage {
                    Stage::Deleted if turn == 0 => {
                        assert_eq!(snapshot(&path), before, "{stage:?}");
                    }
                    _ => untouched(&path, &before),
                }
                assert_eq!(leftovers(&sandbox, &path), kept, "{stage:?}");
            }
        }
    }
}

#[test]
fn an_interrupted_restore_is_finished() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let stages = [Stage::Restoring, Stage::Prepared, Stage::Restored];
    for (number, stage) in stages.into_iter().enumerate() {
        for fault in [Fault::Crash, Fault::Fail(Failure::Other(5))] {
            let path = marked(
                &sandbox,
                &format!("back {number} {}.bin", matches!(fault, Fault::Crash)),
            );
            let before = snapshot(&path);
            let kept = leftovers(&sandbox, &path);
            let mut system = sandbox.system();
            let undo = act(&mut system, &quarantine(&path, CONTENT)).expect("quarantine");
            system.hook.at = Some((stage, fault));
            let done = interrupted(|| system.undo(&undo));
            assert_ne!(done, Some(Ok(())), "{stage:?} not reached");
            let mut system = sandbox.system();
            for turn in 0..2 {
                system
                    .undo(&undo)
                    .unwrap_or_else(|e| panic!("{stage:?}: {e:?}"));
                // A file already in its place is read to be recognised.
                match stage {
                    Stage::Restored => untouched(&path, &before),
                    _ if turn == 0 => assert_eq!(snapshot(&path), before, "{stage:?}"),
                    _ => untouched(&path, &before),
                }
                assert_eq!(leftovers(&sandbox, &path), kept, "{stage:?}");
            }
        }
    }
}

#[test]
fn a_file_swapped_while_it_is_compared_keeps_the_container() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let stream = |path: &Path| PathBuf::from(format!("{}:kept", path.display()));
    let path = sandbox.file("swap.bin", CONTENT);
    std::fs::write(stream(&path), b"stream").expect("stream");
    let mut system = sandbox.system();
    let undo = act(&mut system, &quarantine(&path, CONTENT)).expect("quarantine");
    // The same content without the stream; and another content with it.
    std::fs::write(&path, CONTENT).expect("write");
    let other = sandbox.file("other.bin", b"another content");
    std::fs::write(stream(&other), b"stream").expect("stream");
    let aside = sandbox.folder.join("files").join("aside.bin");
    let at = path.clone();
    system.hook.run = Some((
        Stage::Compared,
        Box::new(move || {
            std::fs::rename(&at, &aside).expect("move away");
            std::fs::rename(&other, &at).expect("put another");
        }),
    ));
    assert_eq!(system.undo(&undo), Err(Failure::Changed));
    assert!(system.held_size(&undo).is_ok(), "the container is gone");
}

#[test]
fn a_full_disk_loses_nothing() {
    let sandbox = Sandbox::new();
    if !elevated(&sandbox) {
        return;
    }
    let path = marked(&sandbox, "full.bin");
    let before = snapshot(&path);
    let kept = leftovers(&sandbox, &path);
    let mut system = sandbox.system();
    system.hook.at = Some((Stage::Writing, Fault::DiskFull(100)));
    // `ERROR_DISK_FULL`.
    let done = act(&mut system, &quarantine(&path, CONTENT));
    assert_eq!(done, Err(Failure::Other(112)));
    untouched(&path, &before);
    assert_eq!(leftovers(&sandbox, &path), kept);

    system.hook.at = None;
    let before = snapshot(&path);
    let undo = act(&mut system, &quarantine(&path, CONTENT)).expect("quarantine");
    system.hook.at = Some((Stage::Restoring, Fault::DiskFull(5)));
    assert_eq!(system.undo(&undo), Err(Failure::Other(112)));
    assert!(!path.exists());
    assert!(
        !leftovers(&sandbox, &path)
            .iter()
            .any(|n| n.ends_with(".tmp"))
    );
    system.hook.at = None;
    system.undo(&undo).expect("restore");
    assert_eq!(snapshot(&path), before);
}

#[test]
fn a_quarantine_folder_that_others_can_enter_is_refused() {
    let sandbox = Sandbox::new();
    // Makes the folder.
    if !elevated(&sandbox) {
        return;
    }
    let folder = sandbox.quarantine();
    let path = sandbox.file("kept.bin", CONTENT);
    let mut system = sandbox.system();
    let count = || fs::read_dir(&folder).expect("list").count();
    let before = count();
    set_permissions(
        &folder,
        "D:P(A;OICI;FA;;;SY)(A;OICI;FA;;;BA)(A;OICI;FR;;;BU)",
    );
    let asked = system.prepare(&quarantine(&path, CONTENT));
    let asked = asked.expect("prepare").expect("data");
    assert_eq!(system.held_size(&asked), Err(Failure::Refused));
    assert_eq!(
        act(&mut system, &quarantine(&path, CONTENT)),
        Err(Failure::Refused)
    );
    assert_eq!(fs::read(&path).expect("read"), CONTENT);
    assert_eq!(count(), before);
}
