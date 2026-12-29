//! Every installed name keeps a whole program, whatever an ordinary user holds open while the
//! programs are replaced or put back.

use std::any::Any;
use std::thread;
use std::time::Duration;

use super::*;
use crate::winpath::oplock::Oplock;

type Hold = fn(&Path) -> Box<dyn Any + Send>;

const HOLDS: [Hold; 3] = [
    closed,
    |path| Box::new(Oplock::shared_file(path)),
    |path| Box::new(Oplock::attributes_only(path)),
];

/// Open for reading, and nobody else may open it.
fn closed(path: &Path) -> Box<dyn Any + Send> {
    sharing(path, 0)
}

fn sharing(path: &Path, share: u32) -> Box<dyn Any + Send> {
    let mut how = OpenOptions::new();
    how.access_mode(GENERIC_READ)
        .share_mode(share)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    Box::new(how.open(path).unwrap())
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
enum What {
    /// The copy, once it is made.
    New,
    /// The program that was replaced, once it has its other name.
    Old,
    /// The folder of the programs, from before the first step.
    Folder,
    /// The program that is to be replaced.
    Installed,
    /// The one that has just been put in place.
    InPlace,
}

/// Holds files between the steps of an installation.
struct Meddler {
    inner: Files,
    hold: Hold,
    what: Vec<(What, Program)>,
    held: Vec<Box<dyn Any + Send>>,
}

impl Meddler {
    fn take(&mut self, now: &[What]) {
        for &(what, program) in &self.what {
            if !now.contains(&what) {
                continue;
            }
            let start = match what {
                What::Folder => {
                    self.held.push((self.hold)(&self.inner.program));
                    continue;
                }
                What::New => format!("{}{NEW}", program.file_name()),
                What::Old => format!("{}{OLD}", program.file_name()),
                What::Installed | What::InPlace => program.file_name().to_owned(),
            };
            let whole = matches!(what, What::Installed | What::InPlace);
            let path = fs::read_dir(&self.inner.program)
                .unwrap()
                .map(|entry| entry.unwrap())
                .find(|entry| {
                    let name = entry.file_name().into_string().unwrap();
                    name == start || (!whole && name.starts_with(&start))
                })
                .expect("there to be held")
                .path();
            self.held.push((self.hold)(&path));
        }
    }
}

impl Disk for Meddler {
    fn lock(&mut self) -> Step {
        self.inner.lock()
    }
    fn open_sources(&mut self) -> Step {
        self.inner.open_sources()
    }
    fn prepare(&mut self, folder: Folder) -> Step<Vec<String>> {
        self.inner.prepare(folder)
    }
    fn stage(&mut self, program: Program) -> Step<Vec<String>> {
        self.inner.stage(program)
    }
    fn switch_in(&mut self) -> Step {
        self.take(&[What::Folder, What::New, What::Installed]);
        self.inner.switch_in()?;
        self.take(&[What::Old, What::InPlace]);
        Ok(())
    }
    fn switch_back(&mut self) -> Step {
        self.inner.switch_back()
    }
    fn finish(&mut self) -> Vec<String> {
        self.inner.finish()
    }
    fn grant_rules(&mut self) -> Step {
        self.inner.grant_rules()
    }
    fn data(&mut self) -> Step<Data> {
        self.inner.data()
    }
    fn remove_programs(&mut self) -> Step<Vec<String>> {
        self.inner.remove_programs()
    }
    fn remove_data(&mut self) -> Step {
        self.inner.remove_data()
    }
}

/// An upgrade of a running service while `what` is held. The programs that are there after it,
/// and once the files are free and nothing else was done.
fn upgrade(hold: Hold, what: &[(What, Program)], starts: bool) -> (Step<Vec<String>>, Root) {
    let root = Root::new();
    root.offer("old");
    root.install().unwrap();
    root.offer("new");
    let mut disk = Meddler {
        inner: root.files(),
        hold,
        what: what.to_vec(),
        held: Vec::new(),
    };
    let steps = std::rc::Rc::default();
    let mut service = Faulty {
        inner: Service(Some(State::Active)),
        steps,
        // Stop, hold, stop, configure, start.
        fail_at: if starts { 0 } else { 5 },
    };
    let done = flow::install(&mut disk, &mut service, &mut NoDesktop, true, false);
    assert_eq!(disk.held.len(), what.len(), "nothing was in the way");
    drop(disk);
    assert_eq!(service.inner.0, Some(State::Active));
    (done, root)
}

/// What the installed names hold, without what is left beside them.
fn programs(root: &Root) -> Vec<(String, String)> {
    let mut found = root.installed();
    found.retain(|(name, _)| PROGRAMS.iter().any(|program| program.file_name() == name));
    found
}

#[test]
fn a_copy_that_is_held_is_put_in_place_all_the_same() {
    for hold in HOLDS {
        for program in PROGRAMS {
            let (done, root) = upgrade(hold, &[(What::New, program)], true);
            assert_eq!(programs(&root), version("new"), "{program:?} {done:?}");
            done.unwrap();
        }
    }
}

#[test]
fn a_replaced_program_that_is_held_is_put_back_all_the_same() {
    for hold in HOLDS {
        for program in PROGRAMS {
            let (done, root) = upgrade(hold, &[(What::Old, program)], false);
            let error = done.unwrap_err();
            assert_eq!(programs(&root), version("old"), "{program:?} {error}");
            assert!(!error.contains("put back"), "{error}");
            root.install().unwrap();
            assert_eq!(root.installed(), version("new"), "{program:?}");
        }
    }
}

#[test]
fn any_program_that_cannot_be_replaced_keeps_them_all() {
    for hold in HOLDS {
        for program in PROGRAMS {
            let (done, root) = upgrade(hold, &[(What::Installed, program)], true);
            let error = done.unwrap_err();
            assert!(error.contains(program.file_name()), "{error}");
            assert_eq!(programs(&root), version("old"), "{program:?} {error}");
        }
    }
}

#[test]
fn a_copy_that_is_held_too_does_not_mix_the_versions() {
    let [service, analyzer, window] = PROGRAMS;
    for hold in HOLDS {
        for held in [
            vec![(What::New, service), (What::Installed, analyzer)],
            vec![(What::New, service), (What::Installed, window)],
            vec![(What::New, analyzer), (What::Installed, window)],
        ] {
            let (done, root) = upgrade(hold, &held, true);
            let error = done.unwrap_err();
            assert_eq!(programs(&root), version("old"), "{held:?} {error}");
        }
    }
}

#[test]
fn a_lock_on_the_folder_is_not_in_the_way() {
    for hold in [HOLDS[1], HOLDS[2]] {
        for starts in [true, false] {
            let (done, root) = upgrade(hold, &[(What::Folder, Program::Service)], starts);
            assert_eq!(done.is_ok(), starts, "{done:?}");
            let expected = version(if starts { "new" } else { "old" });
            assert_eq!(root.installed(), expected, "{done:?}");
        }
    }
}

#[test]
fn a_new_program_that_cannot_be_taken_away_again_keeps_the_others() {
    for hold in HOLDS {
        for program in PROGRAMS {
            let (done, root) = upgrade(hold, &[(What::InPlace, program)], false);
            let error = done.unwrap_err();
            assert!(error.contains("could not be put back"), "{error}");
            assert_eq!(programs(&root), version("new"), "{error}");
        }
    }
}

#[test]
fn a_folder_that_is_held_stops_the_upgrade_before_the_service() {
    let root = Root::new();
    root.offer("old");
    root.install().unwrap();
    root.offer("new");
    // Enough to refuse every new name in the folder.
    let held = sharing(&root.program(), FILE_SHARE_READ);
    let mut service = Service(Some(State::Active));
    let mut files = root.files();
    let error = flow::install(&mut files, &mut service, &mut NoDesktop, true, false).unwrap_err();
    assert!(error.contains("cannot be used"), "{error}");
    drop(files);
    assert_eq!(root.installed(), version("old"));
    drop(held);

    // Nor can it be taken once the installation has begun.
    let mut files = root.files();
    files.prepare(Folder::Program).unwrap();
    let mut how = OpenOptions::new();
    how.access_mode(GENERIC_READ)
        .share_mode(FILE_SHARE_READ)
        .custom_flags(FILE_FLAG_BACKUP_SEMANTICS);
    how.open(root.program()).unwrap_err();
}

#[test]
fn what_is_held_for_a_moment_is_waited_for() {
    let free_soon = |held: Box<dyn Any + Send>| {
        thread::spawn(move || {
            thread::sleep(Duration::from_millis(400));
            drop(held);
        })
    };
    for program in PROGRAMS {
        let root = Root::new();
        root.offer("old");
        root.install().unwrap();
        root.offer("new");
        let holder = free_soon(closed(&root.program().join(program.file_name())));
        root.install().unwrap();
        holder.join().unwrap();
        assert_eq!(root.installed(), version("new"));

        root.offer("later");
        let holder = free_soon(sharing(&root.program(), FILE_SHARE_READ));
        root.install().unwrap();
        holder.join().unwrap();
        assert_eq!(root.installed(), version("later"));
    }
}

/// A power cut between the two steps of the replacement of the service.
fn cut() -> (Root, PathBuf) {
    let root = Root::new();
    root.offer("old");
    root.install().unwrap();
    root.offer("new");
    let name = root.program().join("tripwarden.exe");
    fs::rename(&name, root.program().join("tripwarden.exe.old-1-0")).unwrap();
    (root, name)
}

#[test]
fn a_folder_that_was_held_at_first_is_repaired_before_anything_else() {
    let (root, name) = cut();
    let held = sharing(&root.program(), FILE_SHARE_READ);
    let mut files = root.files();
    files.lock().unwrap();
    assert!(!name.exists());
    drop(held);
    files.prepare(Folder::Program).unwrap();
    assert_eq!(fs::read_to_string(&name).unwrap(), "old Service");
}

#[test]
fn a_program_that_cannot_be_put_back_stops_the_installation_and_is_told() {
    let (root, name) = cut();
    let held = sharing(&root.program(), FILE_SHARE_READ);
    let error = root.install().unwrap_err();
    assert!(error.contains("The service has no program now"), "{error}");
    assert!(!name.exists());
    drop(held);
    root.install().unwrap();
    assert_eq!(root.installed(), version("new"));
}

#[test]
fn a_program_that_is_left_without_its_name_is_told_with_what_to_do() {
    let aside = Path::new(r"C:\Program Files\Tripwarden\tripwarden.exe.old-1-0");
    let text = replacing::missing(Program::Service, aside);
    for part in [
        "The service has no program now",
        "tripwarden.exe is missing",
        "tripwarden.exe.old-1-0",
        "`install --start`",
    ] {
        assert!(text.contains(part), "{text}");
    }
}

#[test]
fn a_second_run_that_fails_too_puts_back_what_the_first_took_away() {
    for program in PROGRAMS {
        // From the check of the programs to install to the start.
        for fail_at in 2..=8 {
            let root = Root::new();
            root.offer("old");
            root.install().unwrap();
            root.offer("new");
            // A power cut between the two steps of a replacement.
            let name = program.file_name();
            let folder = root.program();
            fs::write(folder.join(format!("{name}.old-1-0")), "older").unwrap();
            let newest = folder.join(format!("{name}.old-1766999999999-0"));
            fs::rename(folder.join(name), newest).unwrap();
            let mut disk = Faulty {
                inner: root.files(),
                steps: std::rc::Rc::default(),
                fail_at,
            };
            let mut service = Service(Some(State::Stopped));
            flow::install(&mut disk, &mut service, &mut NoDesktop, true, false).unwrap_err();
            assert_eq!(programs(&root), version("old"), "{name}, step {fail_at}");
        }
    }
}
